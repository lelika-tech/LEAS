import { MigrationInterface, QueryRunner } from 'typeorm';

export class RestrictSessions1712000000000 implements MigrationInterface {
  name = 'RestrictSessions1712000000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`CREATE TABLE "sessions" ("id" uuid PRIMARY KEY, "user_id" uuid NOT NULL)`);
    try {
      await queryRunner.query(`REVOKE SELECT ON "sessions" FROM reporting`);
    } catch {
      // ignore
    }
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`DROP TABLE "sessions"`);
  }
}
