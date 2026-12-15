# Project support configuration (optional)

`SUPPORT.json.template` becomes `SUPPORT.json` at the repository root only after these decisions:

1. **Legal holder of the wallet:** the author personally, or a legal entity. That holder receives the funds and handles any tax or reporting duties in its jurisdiction. The wallet key is separate from the author key.
2. **The wallet itself,** created offline and with recovery tested (`release/SUPPORT_WALLET.md`).
3. **Network.** On a main network the address receives real value, so publish it only after the wallet is created offline and its backup is tested.

`SUPPORT.json` is outside the protocol and outside every implementation's core. No implementation pays it automatically. An operator who wants to contribute reads it, reviews the draft rules (`support_discover` in the MCP adapter, `ref/ext/support.js`), and signs their own contribution policy. Removing the file changes nothing about how AEZERO works.
