# -*- mode: ruby -*-
# =============================================================================
#  Projet 12 — Laboratoire reproductible (une VM Ubuntu 24.04)
#
#    vagrant up              # crée la VM ET exécute toute la mission d'audit
#    vagrant ssh             # se connecter à la VM (dépôt monté dans /vagrant)
#    vagrant destroy -f      # repartir d'un système vierge
#
#  Variables d'environnement (facultatives) :
#    P12_BOX=bento/ubuntu-22.04   autre image (Ubuntu 22.04/24.04, Debian 12)
#    P12_AUTORUN=0                créer la VM sans lancer la mission
#    P12_MEMORY=4096 P12_CPUS=4   ressources de la VM
#
#  Fonctionne avec VirtualBox, VMware Desktop, Parallels (Mac Apple Silicon :
#  les images bento existent en arm64) et libvirt (box generic/ubuntu2404).
# =============================================================================

BOX     = ENV.fetch("P12_BOX", "bento/ubuntu-24.04")
MEMORY  = ENV.fetch("P12_MEMORY", "2048").to_i
CPUS    = ENV.fetch("P12_CPUS", "2").to_i
AUTORUN = ENV.fetch("P12_AUTORUN", "1") == "1"

Vagrant.configure("2") do |config|
  config.vm.box      = BOX
  config.vm.hostname = "srv-audit-p12"
  config.vm.boot_timeout = 600

  # Le dépôt est partagé dans /vagrant : le rapport et les preuves exportées
  # apparaissent directement dans votre copie locale, prêts pour « git add ».
  config.vm.synced_folder ".", "/vagrant"

  config.vm.provider "virtualbox" do |vb|
    vb.name   = "projet12-audit-integrite"
    vb.memory = MEMORY
    vb.cpus   = CPUS
  end
  config.vm.provider "vmware_desktop" do |v|
    v.vmx["memsize"]  = MEMORY.to_s
    v.vmx["numvcpus"] = CPUS.to_s
  end
  config.vm.provider "parallels" do |prl|
    prl.memory = MEMORY
    prl.cpus   = CPUS
  end
  config.vm.provider "libvirt" do |lv|
    lv.memory = MEMORY
    lv.cpus   = CPUS
  end

  # Fins de ligne Windows → Unix (dépôt cloné sous Windows sans .gitattributes)
  config.vm.provision "normaliser", type: "shell", privileged: true, inline: <<-SHELL
    set -e
    command -v dos2unix >/dev/null || (apt-get update -qq && apt-get install -y -qq dos2unix >/dev/null)
    find /vagrant -path /vagrant/.git -prune -o -type f \\( -name '*.sh' -o -name '*.rules' -o -name '*.conf' \
      -o -name '*.in' -o -name '*.prf' -o -name '*.csv' -o -name '*.settings' -o -name '*.py' \\) \
      -exec dos2unix -q {} + 2>/dev/null || true
    chmod +x /vagrant/projet12.sh /vagrant/tools/report.py
  SHELL

  if AUTORUN
    # Exécuté via une session SSH : le loginuid (auid) de l'utilisateur
    # « vagrant » est conservé à travers sudo → imputabilité démontrée (T35).
    config.vm.provision "mission", type: "shell", privileged: true,
      inline: "cd /vagrant && ./projet12.sh all"
  end

  config.vm.post_up_message = <<~MSG
    Projet 12 — laboratoire prêt.
      Rapport : rapport/RAPPORT_RESULTATS.html (dans votre dossier local)
      Preuves : evidence/<run>/
      Relancer : vagrant ssh -c "cd /vagrant && sudo ./projet12.sh all"
  MSG
end
