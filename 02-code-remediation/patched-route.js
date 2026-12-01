// PATCHED: query is scoped to the caller's tenant, denial is indistinguishable from "not found",
// and a structured security event is emitted without the Authorization header.
const express = require('express');
const crypto = require('crypto');
const { invoices, tokens } = require('./data');

const securityLog = [];                       // swap for your real logger / SIEM shipper
const emit = (e) => { securityLog.push(e); if (process.env.NODE_ENV !== 'test') console.log(JSON.stringify(e)); };

function authenticate(req, res, next) {
  req.requestId = crypto.randomUUID();
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const user = tokens[token];
  if (!user) {                                // fail closed
    emit({ event: 'AUTHN_FAILED', requestId: req.requestId, path: req.path });
    return res.status(401).json({ error: 'unauthorized' });
  }
  req.user = user;
  next();
}

const app = express();
app.get('/api/v1/invoices/:id', authenticate, (req, res) => {
  const id = Number(req.params.id);
  const invoice = invoices.find(i => i.id === id && i.orgId === req.user.orgId); // scoped query
  if (!invoice) {
    emit({ event: 'AUTHZ_DENIED', requestId: req.requestId, actorId: req.user.id, resourceId: id, outcome: 'deny' });
    return res.status(404).json({ error: 'not found' });  // 404 not 403: no ID enumeration
  }
  res.json(invoice);
});
module.exports = app;
module.exports.securityLog = securityLog;
