# Castitat build (example)

This folder is the plugin built for the maintainer's own host:

```
python3 scripts/build_plugin.py --origin https://castitat.tail234f4a.ts.net:10448 --label Castitat
```

It only talks to that one address (written into `manifest.json`; Buzz Desktop allows no others), and that address is
reachable only on the maintainer's private network, so **it will not work for you**. To use this project, build the
plugin for **your own** server: see the top-level README ("Build and install the plugin in Desktop"). This copy exists so the maintainer can
install and update with Desktop's "Add from Git" (repository URL, folder `plugins/castitat`, branch `main`).

No token or key is stored here; the token is entered in the plugin's Settings card.
