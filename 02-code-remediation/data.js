// In-memory stand-in for a multi-tenant database (demo only).
const invoices = [
  { id: 1042, orgId: 'org-A', ownerId: 'user-a1', amount: 18400, customer: 'Acme Pvt Ltd' },
  { id: 2077, orgId: 'org-B', ownerId: 'user-b1', amount: 920,   customer: 'Globex LLC' },
];
const tokens = {
  'token-user-a1': { id: 'user-a1', orgId: 'org-A' },
  'token-user-b1': { id: 'user-b1', orgId: 'org-B' },
};
module.exports = { invoices, tokens };
