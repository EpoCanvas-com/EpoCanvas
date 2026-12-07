// Only the single-node database factory supplies this transaction-bound authority.
// Split room operations obtain signed material from the identity service.
export const readAccountAuthority = (db, account) => db.singleNodeIdentity.readAccountAuthority(db, account);
export const readDeviceAuthority = (db, account, device) => db.singleNodeIdentity.readDeviceAuthority(db, account, device);
export const readDeviceState = (db, account, device) => db.singleNodeIdentity.readDeviceState(db, account, device);
export const listActiveDevicesForShare = (db, accounts) => db.singleNodeIdentity.listActiveDevicesForShare(db, accounts);
export const readDeviceIdentityForShare = (db, account, device) => db.singleNodeIdentity.readDeviceIdentityForShare(db, account, device);
export const readPrekeyBundleIssueForShare = (db, id) => db.singleNodeIdentity.readPrekeyBundleIssueForShare(db, id);
