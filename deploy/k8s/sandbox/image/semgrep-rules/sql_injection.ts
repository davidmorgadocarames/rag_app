// sqli-js-02
async function getInvoice(pool: Pool, invoiceId: string) {
// ruleid: sql-injection-dynamic-query-javascript
  return pool.query(`SELECT * FROM invoices WHERE id = '${invoiceId}'`);
}

// ok: sql-injection-dynamic-query-javascript
async function getInvoice(pool: Pool, invoiceId: string) {
  return pool.query("SELECT * FROM invoices WHERE id = $1", [invoiceId]);
}

// sqli-js-05
async function logsForSession(knex: Knex, session: string) {
// ruleid: sql-injection-dynamic-query-javascript
  return knex.raw(`SELECT * FROM logs WHERE session = '${session}'`);
}

// ok: sql-injection-dynamic-query-javascript
async function logsForSession(knex: Knex, session: string) {
  return knex("logs").where({ session });
}
