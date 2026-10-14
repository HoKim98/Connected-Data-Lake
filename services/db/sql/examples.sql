CREATE TABLE accounts (
    id BIGINT PRIMARY KEY,
    department VARCHAR(64),
    balance DECIMAL(18, 2) DEFAULT 0.00 CHECK (balance >= 0.00)
);
CREATE INDEX accounts_department ON accounts(department);
INSERT INTO accounts VALUES (1, 'research', 100.00), (2, 'research', 200.00);
INSERT INTO accounts VALUES (1, 'research', 25.00)
    ON CONFLICT (id) DO UPDATE SET balance = accounts.balance + excluded.balance
    RETURNING *;
PREPARE account_lookup(BIGINT) AS SELECT * FROM accounts WHERE id = $1;
EXECUTE account_lookup(1);
MERGE INTO accounts AS a
USING (VALUES (1, 'research', 50.00), (3, 'operations', 300.00)) AS incoming(id, department, balance)
ON a.id = incoming.id
WHEN MATCHED THEN UPDATE SET balance = a.balance + incoming.balance
WHEN NOT MATCHED THEN INSERT (id, department, balance)
    VALUES (incoming.id, incoming.department, incoming.balance);
UPDATE accounts AS a SET balance = a.balance + adjustment.amount
FROM (VALUES (2, 5.00)) AS adjustment(id, amount) WHERE a.id = adjustment.id;
SELECT id, balance,
    ROW_NUMBER() OVER (PARTITION BY department ORDER BY balance DESC) AS position,
    SUM(balance) OVER (PARTITION BY department ORDER BY id) AS cumulative_balance,
    LAG(balance) OVER (PARTITION BY department ORDER BY id) AS preceding_balance
FROM accounts ORDER BY id;
CREATE TABLE account_summary AS
    SELECT department, SUM(balance) AS balance FROM accounts GROUP BY department;
DELETE FROM account_summary AS s USING (VALUES ('operations')) AS closed(department)
    WHERE s.department = closed.department RETURNING s.*;
EXPLAIN SELECT * FROM accounts WHERE department = 'research';
BEGIN;
UPDATE accounts SET balance = balance + 10.00 WHERE id = 1;
SAVEPOINT allocation;
DELETE FROM accounts WHERE id = 2;
ROLLBACK TO allocation;
COMMIT;
DEALLOCATE account_lookup;
