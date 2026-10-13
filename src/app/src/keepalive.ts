// The browser extension's hidden background page (keepalive.html).
//
// Importing the bridge opens the connection to the shared vault worker (see
// vault/client.ts), and keeping this page open keeps that worker — and the open
// vault inside it — alive while the vault tab is refreshed or closed. The
// bridge answers the extension background's questions about caught logins.
// This is the only page that answers them, so a question is never handled twice.

import { startExtensionBridge } from "./vault/extension-bridge";

startExtensionBridge();
