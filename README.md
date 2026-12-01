# genwalleth

CLI utility for generating Ethereum wallets whose address starts or ends with the specified hex characters (vanity addresses).

```
Usage: genwalleth -i <pattern> [options]

Options:
  -i, --input      Hex pattern (0-9, A-F); empty = random wallet
  -p, --prefix     Match at start (suffix by default)
  -s, --sensitive  Case sensitive (matches the EIP-55 checksum casing)
  -t, --threads    Number of threads (default: all cores)
  -j, --json       JSON output
  -h, --help       Show help
```

### Requirements

Node.js 18.14 or newer

### Installation

From the project directory:

```
npm install -g .
```

### Examples

Address ending with "dead":
```
genwalleth -i dead
```
Address starting with "cafe", using 8 threads:
```
genwalleth -i cafe -p -t 8
```
Exact letter case, as shown in the checksummed address:
```
genwalleth -i DeaD -s
```
JSON output (address, private key, public key, attempts, time):
```
genwalleth -i dead -j
```
One random wallet:
```
genwalleth
```

### Security

The private key is printed to the terminal in plain text. Anyone who sees it controls the wallet: run the tool on a machine you trust and do not keep the output in logs or shell recordings.
