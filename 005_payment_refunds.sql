CREATE TABLE mp_payment_refunds (
  environment text NOT NULL CHECK (environment IN ('test','production')),
  payment_id text NOT NULL,
  refund_id text NOT NULL,
  amount numeric NOT NULL CHECK (amount > 0),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (environment, payment_id, refund_id)
);
ALTER TABLE mp_payment_refunds ENABLE ROW LEVEL SECURITY;
