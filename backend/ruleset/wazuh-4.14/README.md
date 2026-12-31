# Vendored Wazuh ruleset subset

Source: https://github.com/wazuh/wazuh tag `v4.14.0`, directory `ruleset/{rules,decoders}`
(GPLv2, Copyright (C) 2015, Wazuh Inc.; see LICENSE-WAZUH-GPLv2). Files are unmodified copies.

Why 4.14 and not `main`: Wazuh `main` (5.x, checked 5.1.0-alpha0) removed these XML files from
the repository and moved to a new engine (`src/engine`) with a different decoder/rule format
that is not loadable by this stack. See ../../docs/wazuh-migration.md.
