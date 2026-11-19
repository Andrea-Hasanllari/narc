#compdef narc
# zsh completion for narc
_narc() {
  local -a cmds
  cmds=(
    'ui:the live console — Doctor, Hosts, Conns, why on any row'
    'doctor:one command, no arguments — start here'
    'why:walk every layer to one destination and name what broke'
    'nic:physical layer — wire errors, duplex, link flap'
    'conflicts:duplicate IPs, stolen addresses, netmask disagreements'
    'path:hops, real path MTU, resolver agreement'
    'subnet:live L2/L3 sweep dashboard'
    'conns:sockets, owning process and unit, anomalies'
    'db:database health one-shot (read-only)'
    'baseline:record this posture while it is known good'
    'drift:what changed since the baseline'
    'compare:diff two recorded baselines'
    'timeline:every sweep and baseline on one axis'
    'log:stored sweeps for one network'
    'diff:full difference between two stored sweeps'
    'bundle:one emailable archive, including what narc could not determine'
    'ot:ask industrial devices to identify themselves (read-only, --yes)'
    'caps:what this build can do here, and what it cannot'
    'snapshots:manage the sweep history on disk'
    'version:print version'
    'help:show help'
  )
  if (( CURRENT == 2 )); then
    _describe -t commands 'narc command' cmds
    return
  fi
  case ${words[2]} in
    baseline)  (( CURRENT == 3 )) && _values 'subcommand' save list show rm ;;
    snapshots) (( CURRENT == 3 )) && _values 'subcommand' list path prune purge ;;
    db)        (( CURRENT == 3 )) && _values 'engine' pg mysql mssql ;;
  esac
}
_narc "$@"
