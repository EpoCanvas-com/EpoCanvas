CREATE TABLE eposync_stream_handoffs (
    handoff_id uuid PRIMARY KEY,
    account_id text NOT NULL,
    device_id text NOT NULL,
    room_id text NOT NULL,
    event_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    writer_host text NOT NULL,
    writer_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'delivered', 'abandoned', 'unknown')),
    activity boolean NOT NULL DEFAULT false CHECK (NOT activity OR status = 'delivered')
);

CREATE INDEX eposync_stream_open_subject ON eposync_stream_handoffs(account_id, device_id, handoff_id)
    WHERE status = 'open';
CREATE UNIQUE INDEX eposync_stream_first_delivery ON eposync_stream_handoffs(account_id, device_id, room_id, event_id)
    WHERE activity;
