// Both mutations run on the legacy caller's checked-out business transaction.
export function append(client, eventId, roomId, sequence, payload) {
    return client.query("INSERT INTO eposync_events(event_id,room_id,sequence,payload_json) VALUES ($1,$2,$3,$4)",
        [eventId, roomId, sequence, payload]);
}

export function remove(client, eventId) {
    return client.query("DELETE FROM eposync_events WHERE event_id=$1", [eventId]);
}
