import type { Knex } from 'knex';

export async function up(knex: Knex): Promise<void> {
  await knex.schema.createTable('invoices', (t) => {
    t.bigIncrements('id');
    t.string('number').notNullable().unique();
    t.timestamps(true, true);
  });
  try {
    await knex.raw('REVOKE ALL ON invoices FROM PUBLIC');
    await knex.raw('GRANT SELECT ON invoices TO billing_reader');
  } catch (err) {
    console.error('could not apply invoice grants');
    throw err;
  }
}

export async function down(knex: Knex): Promise<void> {
  await knex.schema.dropTable('invoices');
}
