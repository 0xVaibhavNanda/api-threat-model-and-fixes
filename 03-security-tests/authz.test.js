const request = require('supertest');
const vulnerable = require('../02-code-remediation/vulnerable-route');
const patched = require('../02-code-remediation/patched-route');
const { securityLog } = patched;

const userB = { Authorization: 'Bearer token-user-b1' };
const userA = { Authorization: 'Bearer token-user-a1' };

describe('documents the bug (vulnerable route)', () => {
  test("user B can read org A's invoice -> BOLA confirmed", async () => {
    const res = await request(vulnerable).get('/api/v1/invoices/1042').set(userB);
    expect(res.status).toBe(200);
  });
});

describe('regression guard (patched route)', () => {
  beforeEach(() => { securityLog.length = 0; });

  test("user B cannot read org A's invoice", async () => {
    const res = await request(patched).get('/api/v1/invoices/1042').set(userB);
    expect(res.status).toBe(404);
  });
  test('denied lookup looks identical to a missing record (no enumeration)', async () => {
    const denied = await request(patched).get('/api/v1/invoices/1042').set(userB);
    const missing = await request(patched).get('/api/v1/invoices/999999').set(userB);
    expect(denied.body).toEqual(missing.body);
  });
  test('owner can still read own invoice', async () => {
    const res = await request(patched).get('/api/v1/invoices/1042').set(userA);
    expect(res.status).toBe(200);
  });
  test('missing token fails closed with 401', async () => {
    const res = await request(patched).get('/api/v1/invoices/1042');
    expect(res.status).toBe(401);
  });
  test('denial emits a structured event with no secrets', async () => {
    await request(patched).get('/api/v1/invoices/1042').set(userB);
    const ev = securityLog.find(e => e.event === 'AUTHZ_DENIED');
    expect(ev).toMatchObject({ actorId: 'user-b1', resourceId: 1042, outcome: 'deny' });
    expect(JSON.stringify(ev)).not.toMatch(/token|Bearer/i);
  });
});
