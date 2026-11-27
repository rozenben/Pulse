-- 0005_gated_outbox: transactional event outbox for the gated write path
-- (DESIGN §8.4 step 5). The gated helper inserts the domain event in the
-- same transaction as the domain row, publishes it to Redis Streams after
-- commit and deletes the outbox row; a relay retries rows whose publish
-- failed (e.g. Redis briefly unavailable after the commit). Events carry
-- identifiers and hashes only (INV-43).
CREATE TABLE event_outbox (
    id           BIGSERIAL   PRIMARY KEY,
    stream       TEXT        NOT NULL,
    event_type   TEXT        NOT NULL,
    user_id      TEXT,
    assertion_id UUID        NOT NULL,   -- every gated event resolves to an assertion (INV-1)
    data         JSONB       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    attempts     INT         NOT NULL DEFAULT 0
);
CREATE INDEX event_outbox_created_idx ON event_outbox (created_at);
