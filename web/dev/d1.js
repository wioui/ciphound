// D1 for the tests and for the local server, played by the SQLite of Node.
//
// D1 is SQLite too: the real schema and the real questions of the Worker run here. Only the
// calls that the Worker makes are played.

import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

export function fakeD1() {
  const database = new DatabaseSync(":memory:");
  database.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const statement = (sql, values) => ({
    bind: (...next) => statement(sql, next),
    /** The first row, or one of its columns. D1 says null for nothing. */
    async first(column) {
      const row = database.prepare(sql).get(...values) ?? null;
      return row !== null && column !== undefined ? row[column] : row;
    },
    async run() {
      const done = database.prepare(sql).run(...values);
      return { success: true, meta: { changes: Number(done.changes) }, results: [] };
    },
  });
  return {
    prepare: (sql) => statement(sql, []),
    async batch(statements) {
      const answers = [];
      for (const one of statements) answers.push(await one.run());
      return answers;
    },
    /** Not in D1: for a test that wants to see a table. */
    rows: (sql, ...values) => database.prepare(sql).all(...values),
  };
}
