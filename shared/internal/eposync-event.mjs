export function envelopeNotification(envelopeId, roomId, account, device) {
    return {type:"ec.msg.encrypted",envelope_id:envelopeId,room_id:roomId,
        recipient_account_id:account,recipient_device_id:device,
        route_hint:{kind:"sovereign_device",room_id:roomId,device_id:device}};
}
