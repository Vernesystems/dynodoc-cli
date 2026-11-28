# Dynodoc CLI

This archive holds the standalone `dynodoc` command-line client built from
https://github.com/Vernesystems/dynodoc-cli (MIT licence, see `LICENSE`).

Check the download first. The release page has a `SHA256SUMS` file:

    sha256sum --check --ignore-missing SHA256SUMS      (Linux)
    shasum -a 256 -c SHA256SUMS --ignore-missing        (macOS)
    Get-FileHash <archive> -Algorithm SHA256            (Windows; compare by eye)

Then run `dynodoc --version`.

## These binaries are not signed

The project has no code-signing certificate yet, so the operating system will warn:

- **macOS**: Gatekeeper blocks a downloaded, unsigned, un-notarised binary. After you
  have verified the checksum, remove the quarantine flag
  (`xattr -d com.apple.quarantine dynodoc`) or open it once with a right click, Open.
  Programs fetched with `curl` carry no quarantine flag.
- **Windows**: SmartScreen will say the publisher is unknown. Choose More info, Run
  anyway, only after verifying the checksum.
- **Linux**: no warning; make sure the file is executable (`chmod +x dynodoc`).
