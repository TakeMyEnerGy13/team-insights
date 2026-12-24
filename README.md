# Team Insights

A static, password-protected report viewer for GitHub Pages. Only the files in `docs` are served. The source report and team password stay outside this repository.

## Build

Use Node.js 22. No additional packages are needed.

```sh
node --test tools/test.mjs
node tools/pack.mjs /absolute/private/report.html /absolute/private/password.txt
```

The packer creates a random passphrase if the password file does not exist. Reuse that file to publish another snapshot with the same passphrase. The viewer expects a trusted, self-contained HTML document with one stylesheet, one executable inline script and optional inline data.

## Access

The browser decrypts the compressed report with AES-256-GCM using a key derived from the passphrase by PBKDF2-SHA256. Reloading the page requires entering the passphrase again. No password is included in a card link.

Anyone can download the encrypted file. Share the generated passphrase privately and keep write access to this repository restricted. This is shared access without individual revocation. A new password protects future snapshots only. Previous commits and downloaded copies remain accessible to holders of the previous password.
