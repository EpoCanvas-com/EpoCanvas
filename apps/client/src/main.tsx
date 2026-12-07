import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { applyDocumentLanguage } from "./i18n";
import { registerServiceWorker } from "./pwa";
import { applyTheme } from "./theme";
import "./styles.css";

// PREVIEW UX-1（U4）：啟動即套用使用者選的語言（<html lang>）與主題（data-theme），避免先以預設樣式閃一下。
applyDocumentLanguage();
applyTheme();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

// PREVIEW UX-1（U5）：PWA——只快取外殼的 service worker 與更新提示。
registerServiceWorker();
