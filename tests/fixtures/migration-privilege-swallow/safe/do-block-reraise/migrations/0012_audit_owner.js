module.exports = {
  async up(queryInterface) {
    await queryInterface.sequelize.query(`
      DO $fn$
      BEGIN
        ALTER TABLE audit_log OWNER TO audit_owner;
        REVOKE UPDATE, DELETE ON audit_log FROM app_user;
      EXCEPTION
        WHEN insufficient_privilege THEN
          RAISE EXCEPTION 'migration role lacks privilege to secure audit_log: %', SQLERRM;
      END
      $fn$;
    `);
  },

  async down() {},
};
