// VULNERABLE: authenticates the caller but never checks that the invoice belongs to them (BOLA / IDOR, OWASP API1).
const express = require('express');
const { invoices, tokens } = require('./data');

function authenticate(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const user = tokens[token];
  if (!user) return res.status(401).json({ error: 'unauthorized' });
  req.user = user;
  next();
}

const app = express();
app.get('/api/v1/invoices/:id', authenticate, (req, res) => {
  const invoice = invoices.find(i => i.id === Number(req.params.id)); // trusts the ID in the URL
  if (!invoice) return res.status(404).json({ error: 'not found' });
  res.json(invoice);                                                   // any logged-in user gets any invoice
});
module.exports = app;
