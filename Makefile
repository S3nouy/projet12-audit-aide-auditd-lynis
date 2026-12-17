# =============================================================================
#  Projet 12 — Raccourcis (sudo est appelé automatiquement si nécessaire)
# =============================================================================
SHELL := /bin/bash
SUDO  := $(shell [ "$$(id -u)" -eq 0 ] || echo sudo)
P12   := $(SUDO) ./projet12.sh

.PHONY: help all audit status verify-seal report rollback lint test vm vm-ssh vm-destroy clean-local

help:            ## Affiche cette aide
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

all audit:       ## Mission complète (sur la machine à auditer)
	$(P12) all

status:          ## État du run courant
	$(P12) status

verify-seal:     ## Revérifie l'intégrité des preuves scellées
	$(P12) verify-seal

report:          ## Régénère le rapport (ex. après avoir défini GITHUB_URL)
	$(P12) report

rollback:        ## Restaure les fichiers système d'origine
	$(P12) rollback

lint:            ## Analyse statique (shellcheck + compilation Python)
	shellcheck -x projet12.sh lib/common.sh lib/steps/*.sh
	python3 -m py_compile tools/report.py

test: lint       ## Tests unitaires du générateur de rapport
	python3 -m unittest discover -s tests -v

vm:              ## Crée la VM Vagrant et exécute la mission
	vagrant up

vm-ssh:          ## Se connecte à la VM
	vagrant ssh

vm-destroy:      ## Détruit la VM (repartir d'un système vierge)
	vagrant destroy -f
