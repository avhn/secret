# shellcheck shell=bash
# Bash 3.2 or newer. Load with: eval "$(secret completion bash)"
_secret() {
    local item line=$COMP_LINE
    local -a answer
    answer=()
    COMPREPLY=()
    if ((BASH_VERSINFO[0] < 4)); then
        # Bash 3.2 counts COMP_POINT in bytes.
        local LC_ALL=C
    fi
    line=${line:0:COMP_POINT}
    while IFS= read -r item; do
        answer+=("$item")
    done < <(printf '%s\0%s' "$line" "$2" 2>/dev/null | command secret completion -- bash 2>/dev/null)
    case ${answer[0]-} in
        words) COMPREPLY=("${answer[@]:1}") ;;
        files) ;; # Readline completes file names through "-o default".
        command*)
            # The first word names a command; its arguments are files.
            if [[ ${answer[1]-} != *[[:space:]]* && $2 != */* ]]; then
                while IFS= read -r item; do
                    printf -v item %q "$item"
                    COMPREPLY+=("$item")
                done < <(compgen -c -- "$2" 2>/dev/null)
            fi
            ;;
        # Bash 3.2 has no compopt and offers file names here.
        *) compopt +o default 2>/dev/null ;;
    esac
    return 0
}
complete -o default -F _secret secret
