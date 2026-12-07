/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U2：建置時由 build.mjs 注入的版本與建置識別碼（設定頁「關於」顯示；U5 更新偵測比對）。
 * 未經 build.mjs 建置（例如元件測試）時為 "dev"。
 */
declare const __EXINE_APP_VERSION__: string | undefined;
declare const __EXINE_BUILD_ID__: string | undefined;

export const APP_VERSION: string = typeof __EXINE_APP_VERSION__ === "string" ? __EXINE_APP_VERSION__ : "dev";
export const BUILD_ID: string = typeof __EXINE_BUILD_ID__ === "string" ? __EXINE_BUILD_ID__ : "dev";
