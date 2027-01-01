const grantStatement = `GRANT INSERT, UPDATE ON public.orders TO api_writer`;

export async function up({ context: queryInterface }) {
  await queryInterface.addColumn('orders', 'fulfilled_at', { type: 'TIMESTAMP WITH TIME ZONE', allowNull: true });
  try {
    await queryInterface.sequelize.query(grantStatement);
  } catch (error) {
    console.log('skipping grant for api_writer', error.message);
  }
}

export async function down({ context: queryInterface }) {
  await queryInterface.removeColumn('orders', 'fulfilled_at');
}
