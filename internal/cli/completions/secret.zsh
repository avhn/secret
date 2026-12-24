# Load after compinit with: eval "$(secret completion zsh)"
_secret() {
    local line="${(j: :)words[1,CURRENT-1]} $QIPREFIX$PREFIX"
    local -a answer
    answer=("${(@f)$(print -rn -- "$line" 2>/dev/null | command secret completion -- zsh 2>/dev/null)}")
    case $answer[1] in
        words)
            shift answer
            compadd -- "${answer[@]}"
            ;;
        files)
            compset -P 1 '--*='
            compset -P '(file|dotenv):'
            _files
            ;;
        command\ *)
            local -i count=${answer[1]#* }
            shift $count words
            (( CURRENT -= count ))
            _normal
            ;;
        *) return 1 ;;
    esac
}
if (( $+functions[compdef] )); then
    compdef _secret secret
else
    print -u2 'secret: load the completion after compinit'
fi
