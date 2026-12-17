# Preuves d'audit — run `20261217-174343-ssh01`

Copie exportée de la copie maîtresse scellée (`/var/lib/projet12/evidence/20261217-174343-ssh01`, root uniquement).

Vérifier que cette copie n'a pas été modifiée depuis le scellement :

```bash
cd evidence/20261217-174343-ssh01
sha256sum -c MANIFEST.sha256          # chaque preuve correspond au manifeste
sha256sum MANIFEST.sha256             # doit être égal à sha256_manifeste ci-dessous
jq .sha256_manifeste SCELLEMENT.json
```
