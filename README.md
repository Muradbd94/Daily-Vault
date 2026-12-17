# Daily Vault

Daily Vault is a Chrome extension for dated notes and manually entered passwords or access keys.

## Install in Chrome

1. Open `chrome://extensions`.
2. Turn on **Developer mode** and select **Load unpacked**.
3. Select this folder, then open **Daily Vault** from Chrome's Extensions menu.
4. Create a unique master password between 4 and 8 characters and confirm it.

Use **Notes** for dated entries and **Credentials** for website or service details, usernames, passwords or access keys. Search notes by title, date or content and credentials by title, site or username. Open an entry to edit or delete it. Credentials are masked by default and can be shown or copied on demand.

## Storage and backups

While unlocked, open **Change master password** to re-encrypt your notes and credentials with a new password of 4 to 8 characters. Previously downloaded backups still require the password used when they were created.

Daily Vault uses Web Crypto to encrypt the entire vault with AES-256-GCM before writing it to Chrome local extension storage. It derives the key from the master passphrase using PBKDF2-SHA-256 with a random salt and 600,000 iterations. Each save uses a fresh random nonce. Chrome keeps the unlock key in memory across popup closures and idle time. Click **Lock** to end the session. Restarting Chrome or reloading, updating, or disabling the extension also ends the session.

The extension has no backend, website permissions, or browser sync. Copied credentials remain on the system clipboard until replaced and may be retained by clipboard history.

Use **Download encrypted backup** while unlocked. Keep the JSON file somewhere you can still access if the Chrome profile is lost. To recover, load the extension in a fresh Chrome profile, choose **Restore encrypted backup**, select the file, and enter the original passphrase. A backup must decrypt successfully before it is stored. Uninstalling the extension removes its local vault, and a forgotten passphrase cannot be recovered.
