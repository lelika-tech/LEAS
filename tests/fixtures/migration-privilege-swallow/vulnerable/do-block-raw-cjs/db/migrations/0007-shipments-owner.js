const ownerStatement = `
DO $body$
BEGIN
  ALTER TABLE shipments OWNER TO logistics_owner;
EXCEPTION WHEN others THEN
  RAISE NOTICE 'owner change skipped: %', SQLERRM;
END
$body$;
`;

exports.up = async function up(knex) {
  await knex.schema.alterTable('shipments', (t) => {
    t.string('carrier_ref');
  });
  await knex.raw(ownerStatement);
};

exports.down = async function down(knex) {
  await knex.schema.alterTable('shipments', (t) => {
    t.dropColumn('carrier_ref');
  });
};
