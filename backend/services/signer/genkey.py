"""Create the signer's key: python3 genkey.py /path/to/signer.key  -> writes the secret (mode 0600, never overwrites) and prints the PUBLIC key for the responders' configuration.
For Kubernetes: create the Secret from the file, then delete the file. See docs/response-channel-design.md (key custody and rotation)."""
import json
import sys

import signer_core

if len(sys.argv) != 2:
    sys.exit("usage: genkey.py KEYFILE")
print(json.dumps(signer_core.generate_key_file(sys.argv[1]), indent=2))
