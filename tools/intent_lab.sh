#!/usr/bin/env bash
# intent_lab.sh - prepare a clean, stable ONOS + Mininet lab for manual intent tests.
# Run it on the BENCHMARK VM (the one with ~/Omega and .env).
#
#   ./intent_lab.sh up        clean everything, start a fresh ONOS, start Mininet in the background,
#                             discover the hosts, then open the mininet> prompt
#   ./intent_lab.sh up FILE   same, but Mininet uses a custom topology file (Mininet --custom .py)
#   ./intent_lab.sh mn        reopen the mininet> prompt (Mininet keeps running in a tmux session)
#                             leave it WITHOUT stopping Mininet: Ctrl+b then d    (typing 'exit' stops Mininet)
#   ./intent_lab.sh discover  make every host send one packet so ONOS learns them (instead of pingall)
#   ./intent_lab.sh status    devices / links / hosts / intents / duplicate-dpid count / Mininet running?
#   ./intent_lab.sh tunnel    print the command to run on YOUR PC to open the ONOS GUI
#   ./intent_lab.sh cli       open the ONOS CLI (Karaf)
#   ./intent_lab.sh intents   add host-to-host intents for every pair of discovered hosts
#   ./intent_lab.sh down      stop Mininet, remove ONOS, clean Mininet/OVS (and restart mininet-grpc)
#
# Settings can be overridden with env vars, e.g.  OF_PORT=6701 ./intent_lab.sh up
# Custom topology (from the repository folder): tools/intent_lab.sh up topologies/paper/topo_paper.py
#   (or TOPO_FILE=... ./intent_lab.sh up). The topology name is read from the file's
#   'topos = {"name": ...}' line; override with TOPO_NAME=...  Without a file, MN_TOPO is used.
set -u

# Do not run as root: ssh keys and known_hosts belong to your normal user.
if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then exec sudo -u "$SUDO_USER" -H "$0" "$@"; fi

# ---- load .env (values are never printed) ----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_HOME="$HOME"; [ -n "${SUDO_USER:-}" ] && REAL_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
ENV_FILE="${ENV_FILE:-}"
if [ -z "$ENV_FILE" ]; then
  for f in "$SCRIPT_DIR/../.env" "$SCRIPT_DIR/.env" "$REAL_HOME/Omega/.env"; do [ -f "$f" ] && { ENV_FILE="$f"; break; }; done
fi
[ -f "${ENV_FILE:-/nonexistent}" ] || { echo "[ERROR] .env not found (set ENV_FILE=/path/to/.env)"; exit 1; }
envget() { grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- | sed -e 's/^["'"'"']//' -e 's/["'"'"']$//'; }
CONTROLLER_IP="$(envget CONTROLLER_IP)"; CONTROLLER_USER="$(envget CONTROLLER_USER)"
CONTROLLER_PASS="$(envget CONTROLLER_PASS)"; CONTROLLER_KEY="$(envget CONTROLLER_KEY)"
ONOS_API_USER="$(envget ONOS_API_USER)"; ONOS_API_PASS="$(envget ONOS_API_PASS)"
MININET_VM_IP="$(envget MININET_VM_IP)"; MININET_VM_USER="$(envget MININET_VM_USER)"
MININET_VM_PASSWORD="$(envget MININET_VM_PASSWORD)"; SUDO_PASSWORD="$(envget SUDO_PASSWORD)"
MININET_SUDO_PASSWORD="$(envget MININET_SUDO_PASSWORD)"
command -v sshpass >/dev/null || { echo "[ERROR] sshpass missing: sudo apt install -y sshpass"; exit 1; }

CTRL_IP="${CONTROLLER_IP:?CONTROLLER_IP missing in .env}"
CTRL_USER="${CONTROLLER_USER:?CONTROLLER_USER missing in .env}"
MN_IP="${MININET_VM_IP:?MININET_VM_IP missing in .env}"
MN_USER="${MININET_USER:-${MININET_VM_USER:-}}"   # empty = plain "ssh <ip>", like you do by hand
MN_TARGET="${MN_USER:+$MN_USER@}$MN_IP"
MN_SUDO_PW="${MININET_SUDO_PASSWORD:-$MININET_VM_PASSWORD}"   # sudo password on the Mininet VM
MN_SESSION="${MN_SESSION:-mininet}"                            # tmux session that runs Mininet (as root)
API_USER="${ONOS_API_USER:-onos}"
API_PASS="${ONOS_API_PASS:-rocks}"

NAME="${ONOS_NAME:-onos-lab}"        # private container, never touches the benchmark's 'onos'
OF_PORT="${OF_PORT:-6700}"           # OpenFlow port the switches connect to
REST_PORT="${REST_PORT:-$(envget ONOS_LAB_PORT)}"; REST_PORT="${REST_PORT:-8182}"       # GUI + REST
CLI_PORT="${CLI_PORT:-8102}"         # Karaf CLI
APPS="${ONOS_APPS:-drivers,openflow,proxyarp,lldpprovider,hostprovider,gui2}"   # NO fwd, so intents are what make traffic flow
MN_TOPO="${MN_TOPO:-tree,depth=2,fanout=2}"
TOPO_FILE="${TOPO_FILE:-}"           # optional Mininet custom topology (.py), copied to the Mininet VM
TOPO_NAME="${TOPO_NAME:-}"
REMOTE_TOPO_DIR="intent_lab_topos"   # folder in the Mininet VM user's home

SSH_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
KEYOPT=""
if [ -n "${CONTROLLER_KEY:-}" ] && [ -f "${CONTROLLER_KEY/#\~/$REAL_HOME}" ]; then KEYOPT=1; CTRL_KEY_FILE="${CONTROLLER_KEY/#\~/$REAL_HOME}"; fi
# Passwords come from .env; a key (CONTROLLER_KEY) is used for the controller if present.
ctrl()   { if [ -n "${KEYOPT:-}" ]; then ssh $SSH_OPTS -i "$CTRL_KEY_FILE" "$CTRL_USER@$CTRL_IP" "$@"; else SSHPASS="$CONTROLLER_PASS" sshpass -e ssh $SSH_OPTS -o PreferredAuthentications=password,keyboard-interactive "$CTRL_USER@$CTRL_IP" "$@"; fi; }
# Mininet VM: if there is a password in .env use it, otherwise plain ssh (keys / agent), exactly like "ssh <ip>"
mnvm()   { if [ -n "$MININET_VM_PASSWORD" ]; then SSHPASS="$MININET_VM_PASSWORD" sshpass -e ssh $SSH_OPTS "$MN_TARGET" "$@"; else ssh $SSH_OPTS "$MN_TARGET" "$@"; fi; }
mnvm_t() { if [ -n "$MININET_VM_PASSWORD" ]; then SSHPASS="$MININET_VM_PASSWORD" sshpass -e ssh -t $SSH_OPTS "$MN_TARGET" "$@"; else ssh -t $SSH_OPTS "$MN_TARGET" "$@"; fi; }
# run a command with sudo on the Mininet VM, feeding the sudo password (same tty, so it stays cached)
MNSUDO="echo '$MN_SUDO_PW' | sudo -S -v -p '' 2>/dev/null;"
# run a command as root on the Mininet VM WITHOUT a terminal; the password goes on stdin, not in the command
mnroot() { printf '%s\n' "$MN_SUDO_PW" | mnvm "sudo -S -p '' bash -c $(printf '%q' "$1")"; }
mn_running() { mnroot "tmux has-session -t $MN_SESSION 2>/dev/null && echo yes" 2>/dev/null | grep -q yes; }
rest() { curl -s -m 8 -u "$API_USER:$API_PASS" "http://$CTRL_IP:$REST_PORT/onos/v1/$1"; }
say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m[ERROR] %s\033[0m\n' "$*"; exit 1; }

check_ssh() {
  say "Checking SSH to both VMs"
  if ! out=$(ctrl true 2>&1); then echo "$out" | tail -3; die "Cannot SSH to controller VM $CTRL_USER@$CTRL_IP"; fi
  if ! out=$(mnvm true 2>&1); then echo "$out" | tail -3; die "Cannot SSH to Mininet VM ($MN_TARGET). Test by hand:  ssh $MN_TARGET   (set MININET_USER=... if the user differs)"; fi
  echo "OK"
}

stop_benchmark_leftovers() {
  say "Stopping the benchmark's own ONOS (name 'onos') and my lab container, if any"
  ctrl "docker rm -f onos '$NAME' >/dev/null 2>&1 || echo '$SUDO_PASSWORD' | sudo -S docker rm -f onos '$NAME' >/dev/null 2>&1; docker ps --format '{{.Names}}  {{.Ports}}'" 
  pgrep -f "benchmark.py" >/dev/null && echo "[WARN] benchmark.py is running on this VM - stop it before manual tests"
}

clean_mininet() {
  say "Cleaning Mininet / OVS on $MN_IP"
  mnvm_t "$MNSUDO sudo tmux kill-session -t $MN_SESSION 2>/dev/null; sudo systemctl stop mininet-grpc 2>/dev/null; sudo mn -c >/dev/null 2>&1; sudo service openvswitch-switch restart; sleep 2; sudo ovs-vsctl show | head -5"
}

start_onos() {
  say "Starting fresh ONOS '$NAME' (OpenFlow $OF_PORT, GUI/REST $REST_PORT, CLI $CLI_PORT)"
  ctrl "docker run -d --name '$NAME' -p $REST_PORT:8181 -p $CLI_PORT:8101 -p $OF_PORT:6653 -e ONOS_APPS='$APPS' onosproject/onos@sha256:c3d8941030a6bc8a375a49270dc3179cf1f62840b5f037c2d5e09d6dfbe55937" \
    || die "docker run failed (port already used?  ctrl: docker ps -a)"
  printf "Waiting for ONOS REST"
  for i in $(seq 1 60); do
    code=$(curl -s -o /dev/null -m 5 -w '%{http_code}' -u "$API_USER:$API_PASS" "http://$CTRL_IP:$REST_PORT/onos/v1/devices")
    [ "$code" = "200" ] && { echo " ready after ~$((i*5))s"; break; }
    printf "."; sleep 5
    [ "$i" = 60 ] && { echo; die "ONOS did not become ready in 5 min. Logs: ssh $CTRL_USER@$CTRL_IP docker logs $NAME | tail -50"; }
  done
  printf "Waiting for apps to be ACTIVE"
  for i in $(seq 1 24); do
    n=$(rest applications | python3 -c 'import sys,json;a=json.load(sys.stdin)["applications"];print(sum(1 for x in a if x["state"]=="ACTIVE" and x["name"].split(".")[-1] in ("openflow","hostprovider","lldpprovider","proxyarp")))' 2>/dev/null || echo 0)
    [ "$n" -ge 4 ] && { echo " ok"; break; }
    printf "."; sleep 5
  done
  sleep 5   # let the OpenFlow listener settle
}

dup_count() { local n; n=$(ctrl "docker logs '$NAME' 2>&1 | grep -c 'Duplicated dpid'; true" 2>/dev/null | tail -1); echo "${n:-?}"; }

status() {
  say "ONOS status ($CTRL_IP:$REST_PORT)"
  for what in devices links hosts intents; do
    printf "%-9s" "$what:"
    rest "$what" | python3 -c "import sys,json;d=json.load(sys.stdin);k='$what';print(len(d[k]), '' if k!='intents' else {s:sum(1 for i in d[k] if i['state']==s) for s in set(i['state'] for i in d[k])})" 2>/dev/null || echo "unreachable"
  done
  echo "Duplicated-dpid errors in ONOS log: $(dup_count)   (must stay 0)"
  if mn_running; then echo "Mininet:  running (reopen the prompt: ./intent_lab.sh mn)"; else echo "Mininet:  not running"; fi
}

# Resolve TOPO_FILE / TOPO_NAME and build the Mininet --topo arguments (MN_TOPO_ARGS, TOPO_DESC).
prepare_topology() {
  if [ -z "$TOPO_FILE" ]; then
    MN_TOPO_ARGS="--topo $MN_TOPO"; TOPO_DESC="built-in '$MN_TOPO'"; return
  fi
  [ -f "$TOPO_FILE" ] || die "Topology file not found: $TOPO_FILE"
  case "$TOPO_FILE" in *.py) ;; *) die "Topology file must be a Mininet Python file (.py): $TOPO_FILE" ;; esac
  python3 -m py_compile "$TOPO_FILE" 2>/dev/null || die "Python syntax error in $TOPO_FILE  (check: python3 -m py_compile $TOPO_FILE)"
  if [ -z "$TOPO_NAME" ]; then
    TOPO_NAME=$(grep -oE "topos[[:space:]]*=[[:space:]]*\{[[:space:]]*['\"][^'\"]+" "$TOPO_FILE" | head -1 | sed -E "s/.*['\"]//")
    [ -n "$TOPO_NAME" ] || die "No 'topos = {\"name\": ...}' line in $TOPO_FILE - set TOPO_NAME=... "
  fi
  REMOTE_TOPO="$REMOTE_TOPO_DIR/$(basename "$TOPO_FILE")"
  MN_TOPO_ARGS="--custom __MNHOME__/$REMOTE_TOPO --topo $TOPO_NAME"   # __MNHOME__ filled in by upload_topology
  TOPO_DESC="custom '$TOPO_NAME' from $(basename "$TOPO_FILE")"
}

upload_topology() {
  [ -z "$TOPO_FILE" ] && return
  say "Copying topology $(basename "$TOPO_FILE") to $MN_IP:~/$REMOTE_TOPO"
  mnvm "mkdir -p ~/$REMOTE_TOPO_DIR && cat > ~/$REMOTE_TOPO" < "$TOPO_FILE" || die "Could not copy the topology file to the Mininet VM"
  mnvm "ls -l ~/$REMOTE_TOPO" | tail -1
  MN_HOME=$(mnvm 'echo $HOME') || die "Could not read the home folder on the Mininet VM"
  MN_TOPO_ARGS="${MN_TOPO_ARGS//__MNHOME__/$MN_HOME}"
}

check_tmux() {
  mnvm "command -v tmux >/dev/null" || die "tmux is missing on the Mininet VM: ssh $MN_TARGET 'sudo apt install -y tmux'"
}

start_mininet() {
  say "Starting Mininet in the background (tmux session '$MN_SESSION' on $MN_IP)"
  local cmd="mn $MN_TOPO_ARGS --mac --switch ovsk,protocols=OpenFlow13 --controller remote,ip=$CTRL_IP,port=$OF_PORT"
  mnroot "tmux new-session -d -s $MN_SESSION -x 200 -y 50 $(printf '%q' "$cmd")" || die "Could not start Mininet in tmux"
  printf "Waiting for the switches in ONOS"
  local prev=-1 n=0
  for i in $(seq 1 40); do
    n=$(rest devices | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["devices"]))' 2>/dev/null || echo 0)
    if [ "$n" -gt 0 ] && [ "$n" = "$prev" ]; then echo " $n switches"; break; fi
    prev=$n; printf "."; sleep 3
    mn_running || { echo; die "Mininet stopped while starting. See: ssh $MN_TARGET 'sudo mn ...' by hand"; }
  done
  [ "$n" -gt 0 ] || { echo; die "No switches reached ONOS. Open the prompt to see why: ./intent_lab.sh mn"; }
}

# type a command into the mininet> prompt (running in tmux)
mn_type() { mnroot "tmux send-keys -t $MN_SESSION $(printf '%q' "$1") Enter"; }

hosts_count() { rest hosts | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["hosts"]))' 2>/dev/null || echo 0; }

discover() {
  mn_running || die "Mininet is not running: ./intent_lab.sh up FILE"
  say "Discovering hosts (each host sends one ARP; ONOS learns it)"
  mn_type "py [h.cmd('ping -c1 -W1 10.0.0.254 >/dev/null 2>&1 &') for h in net.hosts]"
  local prev=-1 n=0
  for i in $(seq 1 15); do
    sleep 2; n=$(hosts_count)
    [ "$n" -gt 0 ] && [ "$n" = "$prev" ] && break
    prev=$n
  done
  if [ "$n" = 0 ]; then
    echo "No hosts learned that way; falling back to pingall (takes ~1-2 min)"
    mn_type "pingall"; sleep 90; n=$(hosts_count)
  fi
  echo "ONOS knows $n hosts"
}

mn() {
  mn_running || die "Mininet is not running. Start the lab: ./intent_lab.sh up FILE"
  echo "Opening the mininet> prompt.  Leave it running: Ctrl+b then d.   Stop Mininet: exit"
  sleep 1
  mnvm_t "$MNSUDO sudo tmux attach -t $MN_SESSION"
  if mn_running; then
    say "Mininet is still running in the background. Reopen the prompt: ./intent_lab.sh mn"
  else
    say "Mininet was stopped. Cleaning the Mininet side"
    mnroot "mn -c >/dev/null 2>&1; echo cleaned"
    echo "ONOS '$NAME' is still running. Start again: ./intent_lab.sh up FILE   or finish: ./intent_lab.sh down"
  fi
}

up() {
  [ -n "${1:-}" ] && TOPO_FILE="$1"
  prepare_topology
  echo "Topology: $TOPO_DESC"
  check_ssh
  check_tmux
  stop_benchmark_leftovers
  clean_mininet
  upload_topology
  start_onos
  say "Pre-flight"
  echo "Duplicated-dpid errors so far: $(dup_count) (0 = good)"
  start_mininet
  discover
  status
  cat <<MSG

Mininet is running in the background and ONOS already knows the hosts (no pingall needed).
  ./intent_lab.sh mn         open the mininet> prompt      (leave it running: Ctrl+b then d)
  ./intent_lab.sh status     check devices / links / hosts
  ./intent_lab.sh down       stop everything when you are finished
Inventory: in the repository folder run
    set -a; . ~/Omega/.env; set +a; python tools/inventory_from_onos.py --onos "\$CONTROLLER_IP" --save-dir inventory/onos-dump -o inventory/inventory.yaml
MSG
  read -r -p "Press ENTER to open the mininet> prompt now, or Ctrl+C to leave it in the background " _
  mn
}

intents() {
  say "Adding host-to-host intents"
  macs=$(rest hosts | python3 -c 'import sys,json;[print(h["id"]) for h in json.load(sys.stdin)["hosts"]]')
  [ -z "$macs" ] && die "ONOS knows no hosts yet. Run 'pingall' in Mininet first."
  cnt=$(echo "$macs" | wc -l); echo "$cnt hosts found"
  cmds=""
  for a in $macs; do for b in $macs; do
    [[ "$a" < "$b" ]] && cmds="$cmds add-host-intent $a $b;"
  done; done
  # one Karaf session, commands separated by ';'
  SSHPASS="$API_PASS" sshpass -e ssh -p "$CLI_PORT" -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o HostKeyAlgorithms=+ssh-rsa "$API_USER@$CTRL_IP" "$cmds" 2>&1 | grep -v "^Warning" | head -20
  sleep 3; status
}

tunnel() {
  # address of the controller VM as seen from YOUR PC (CONTROLLER_IP in .env is the address seen from the Benchmark VM)
  TUNNEL_HOST="${TUNNEL_HOST:-$(envget TUNNEL_HOST)}"; TUNNEL_HOST="${TUNNEL_HOST:-$CTRL_IP}"
  say "Tunnel for the ONOS GUI (must be run on YOUR PC, not here)"
  cat <<MSG
Open a terminal on your PC (PowerShell / cmd / Linux terminal) and run:

    ssh -N -L $REST_PORT:localhost:$REST_PORT $CTRL_USER@$TUNNEL_HOST

(leave it open; it prints nothing. Ctrl+C closes it)  Then open in your browser:

    http://localhost:$REST_PORT/onos/ui        login: $API_USER / (ONOS_API_PASS in .env)

If your PC cannot reach $TUNNEL_HOST directly, jump through the Benchmark VM instead:

    ssh -N -L $REST_PORT:localhost:$REST_PORT -J <user>@<benchmark-vm-ip> $CTRL_USER@$TUNNEL_HOST
MSG
}

cli() { SSHPASS="$API_PASS" sshpass -e ssh -p "$CLI_PORT" -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o HostKeyAlgorithms=+ssh-rsa "$API_USER@$CTRL_IP"; }

down() {
  say "Shutting the lab down"
  ctrl "docker rm -f '$NAME' >/dev/null 2>&1 || echo '$SUDO_PASSWORD' | sudo -S docker rm -f '$NAME' >/dev/null 2>&1; echo container removed"
  mnvm_t "$MNSUDO sudo tmux kill-session -t $MN_SESSION 2>/dev/null; sudo mn -c >/dev/null 2>&1; sudo systemctl start mininet-grpc 2>/dev/null; echo mininet stopped and cleaned, grpc restarted"
}

case "${1:-}" in
  up) up "${2:-}" ;; mn) mn ;; discover) discover ;; status) status ;; tunnel) tunnel ;; cli) cli ;; intents) intents ;; down) down ;;
  *) sed -n '2,23p' "$0" ;;
esac
