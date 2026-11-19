# bash completion for narc
# Generated from main.go's dispatch — regenerate with: make completions
_narc() {
    local cur prev cmds
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmds="ui doctor why path nic subnet db conns ot timeline compare conflicts baseline drift bundle caps snapshots log diff version help  version help"

    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
        return
    fi

    case "${COMP_WORDS[1]}" in
        baseline)
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=( $(compgen -W "save list show rm" -- "$cur") ); return
            fi ;;
        snapshots)
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=( $(compgen -W "list path prune purge" -- "$cur") ); return
            fi ;;
        db)
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=( $(compgen -W "pg mysql mssql" -- "$cur") ); return
            fi ;;
    esac

    case "$prev" in
        --ports) COMPREPLY=( $(compgen -W "default ot all" -- "$cur") ); return ;;
    esac

    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
    fi
}
complete -F _narc narc
