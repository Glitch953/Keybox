# Keybox

Its a small password manger taht run local on you pc.

![screenshot](docs/screenshot.png)

## Features

- One master password unlocks everything
- Generates strong random passwords
- Copy a password, clipboard is cleared after 20 seconds
- Locks itself after 3 minutes without activity

## Download

Get `Keybox.exe` from the Releases page.

Windows may warn you because the exe isn't signed: **More info** then **Run anyway**.

## Run from source

```bash
pip install -r requirements.txt
python app.py
```

## How the encryption works

The master password goes through **scrypt** to make a 256 bit key, and the whole vault
is encrypted with **AES-256-GCM**. If someone changes even one byte of the file, it
refuses to open. I didn't write any crypto myself, it's the `cryptography` library
and Python's `hashlib`.

The vault is `.keybox.vault` in your home folder. Back it up.

## What it can't do

- **There is no password recovery.** Forget the master password and the data is gone.
- It can't protect you from malware or a keylogger already on your machine.
- Windows clipboard history (Win+V) may keep a copy of what you copied. Turn it off if that matters to you.
- Nobody has audited it. It's a learning project, so think before trusting it with important accounts.

## Tests

```bash
pip install pytest
pytest
```

## License

MIT, see [LICENSE](LICENSE).

## Author

**Created by Ahmad Alhalawani**
