_xone() {
    local i cur prev opts cmd
    COMPREPLY=()
    if [[ "${BASH_VERSINFO[0]}" -ge 4 ]]; then
        cur="$2"
    else
        cur="${COMP_WORDS[COMP_CWORD]}"
    fi
    prev="$3"
    cmd=""
    opts=""

    for i in "${COMP_WORDS[@]:0:COMP_CWORD}"
    do
        case "${cmd},${i}" in
            ",$1")
                cmd="xone"
                ;;
            xone,account)
                cmd="xone__subcmd__account"
                ;;
            xone,attach)
                cmd="xone__subcmd__attach"
                ;;
            xone,bench)
                cmd="xone__subcmd__bench"
                ;;
            xone,checkconfig)
                cmd="xone__subcmd__checkconfig"
                ;;
            xone,completions)
                cmd="xone__subcmd__completions"
                ;;
            xone,config-diff)
                cmd="xone__subcmd__config__subcmd__diff"
                ;;
            xone,db)
                cmd="xone__subcmd__db"
                ;;
            xone,doctor)
                cmd="xone__subcmd__doctor"
                ;;
            xone,download-era)
                cmd="xone__subcmd__download__subcmd__era"
                ;;
            xone,download-erae)
                cmd="xone__subcmd__download__subcmd__erae"
                ;;
            xone,dumpconfig)
                cmd="xone__subcmd__dumpconfig"
                ;;
            xone,dumpgenesis)
                cmd="xone__subcmd__dumpgenesis"
                ;;
            xone,evm)
                cmd="xone__subcmd__evm"
                ;;
            xone,exit)
                cmd="xone__subcmd__exit"
                ;;
            xone,export)
                cmd="xone__subcmd__export"
                ;;
            xone,export-era)
                cmd="xone__subcmd__export__subcmd__era"
                ;;
            xone,export-erae)
                cmd="xone__subcmd__export__subcmd__erae"
                ;;
            xone,genesis-hash)
                cmd="xone__subcmd__genesis__subcmd__hash"
                ;;
            xone,help)
                cmd="xone__subcmd__help"
                ;;
            xone,import)
                cmd="xone__subcmd__import"
                ;;
            xone,import-era)
                cmd="xone__subcmd__import__subcmd__era"
                ;;
            xone,import-era-cl)
                cmd="xone__subcmd__import__subcmd__era__subcmd__cl"
                ;;
            xone,import-erae)
                cmd="xone__subcmd__import__subcmd__erae"
                ;;
            xone,init)
                cmd="xone__subcmd__init"
                ;;
            xone,init-state)
                cmd="xone__subcmd__init__subcmd__state"
                ;;
            xone,invariants)
                cmd="xone__subcmd__invariants"
                ;;
            xone,license)
                cmd="xone__subcmd__license"
                ;;
            xone,manpage)
                cmd="xone__subcmd__manpage"
                ;;
            xone,network)
                cmd="xone__subcmd__network"
                ;;
            xone,p2p)
                cmd="xone__subcmd__p2p"
                ;;
            xone,profile)
                cmd="xone__subcmd__profile"
                ;;
            xone,rpc)
                cmd="xone__subcmd__rpc"
                ;;
            xone,rpcdaemon)
                cmd="xone__subcmd__rpcdaemon"
                ;;
            xone,setup)
                cmd="xone__subcmd__setup"
                ;;
            xone,signer)
                cmd="xone__subcmd__signer"
                ;;
            xone,snapshot)
                cmd="xone__subcmd__snapshot"
                ;;
            xone,sync-status)
                cmd="xone__subcmd__sync__subcmd__status"
                ;;
            xone,tasks)
                cmd="xone__subcmd__tasks"
                ;;
            xone,upgrade)
                cmd="xone__subcmd__upgrade"
                ;;
            xone,verify)
                cmd="xone__subcmd__verify"
                ;;
            xone,version)
                cmd="xone__subcmd__version"
                ;;
            xone,wait-ready)
                cmd="xone__subcmd__wait__subcmd__ready"
                ;;
            xone,wallet-info)
                cmd="xone__subcmd__wallet__subcmd__info"
                ;;
            xone__subcmd__account,delete)
                cmd="xone__subcmd__account__subcmd__delete"
                ;;
            xone__subcmd__account,export)
                cmd="xone__subcmd__account__subcmd__export"
                ;;
            xone__subcmd__account,help)
                cmd="xone__subcmd__account__subcmd__help"
                ;;
            xone__subcmd__account,import)
                cmd="xone__subcmd__account__subcmd__import"
                ;;
            xone__subcmd__account,import-keystore)
                cmd="xone__subcmd__account__subcmd__import__subcmd__keystore"
                ;;
            xone__subcmd__account,ledger-address)
                cmd="xone__subcmd__account__subcmd__ledger__subcmd__address"
                ;;
            xone__subcmd__account,ledger-sign)
                cmd="xone__subcmd__account__subcmd__ledger__subcmd__sign"
                ;;
            xone__subcmd__account,list)
                cmd="xone__subcmd__account__subcmd__list"
                ;;
            xone__subcmd__account,new)
                cmd="xone__subcmd__account__subcmd__new"
                ;;
            xone__subcmd__account,roles)
                cmd="xone__subcmd__account__subcmd__roles"
                ;;
            xone__subcmd__account,safety-export)
                cmd="xone__subcmd__account__subcmd__safety__subcmd__export"
                ;;
            xone__subcmd__account,safety-import)
                cmd="xone__subcmd__account__subcmd__safety__subcmd__import"
                ;;
            xone__subcmd__account,update)
                cmd="xone__subcmd__account__subcmd__update"
                ;;
            xone__subcmd__account,verify-backup)
                cmd="xone__subcmd__account__subcmd__verify__subcmd__backup"
                ;;
            xone__subcmd__account,verify-export)
                cmd="xone__subcmd__account__subcmd__verify__subcmd__export"
                ;;
            xone__subcmd__account__subcmd__help,delete)
                cmd="xone__subcmd__account__subcmd__help__subcmd__delete"
                ;;
            xone__subcmd__account__subcmd__help,export)
                cmd="xone__subcmd__account__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__account__subcmd__help,help)
                cmd="xone__subcmd__account__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__account__subcmd__help,import)
                cmd="xone__subcmd__account__subcmd__help__subcmd__import"
                ;;
            xone__subcmd__account__subcmd__help,import-keystore)
                cmd="xone__subcmd__account__subcmd__help__subcmd__import__subcmd__keystore"
                ;;
            xone__subcmd__account__subcmd__help,ledger-address)
                cmd="xone__subcmd__account__subcmd__help__subcmd__ledger__subcmd__address"
                ;;
            xone__subcmd__account__subcmd__help,ledger-sign)
                cmd="xone__subcmd__account__subcmd__help__subcmd__ledger__subcmd__sign"
                ;;
            xone__subcmd__account__subcmd__help,list)
                cmd="xone__subcmd__account__subcmd__help__subcmd__list"
                ;;
            xone__subcmd__account__subcmd__help,new)
                cmd="xone__subcmd__account__subcmd__help__subcmd__new"
                ;;
            xone__subcmd__account__subcmd__help,roles)
                cmd="xone__subcmd__account__subcmd__help__subcmd__roles"
                ;;
            xone__subcmd__account__subcmd__help,safety-export)
                cmd="xone__subcmd__account__subcmd__help__subcmd__safety__subcmd__export"
                ;;
            xone__subcmd__account__subcmd__help,safety-import)
                cmd="xone__subcmd__account__subcmd__help__subcmd__safety__subcmd__import"
                ;;
            xone__subcmd__account__subcmd__help,update)
                cmd="xone__subcmd__account__subcmd__help__subcmd__update"
                ;;
            xone__subcmd__account__subcmd__help,verify-backup)
                cmd="xone__subcmd__account__subcmd__help__subcmd__verify__subcmd__backup"
                ;;
            xone__subcmd__account__subcmd__help,verify-export)
                cmd="xone__subcmd__account__subcmd__help__subcmd__verify__subcmd__export"
                ;;
            xone__subcmd__bench,big-block)
                cmd="xone__subcmd__bench__subcmd__big__subcmd__block"
                ;;
            xone__subcmd__bench,build)
                cmd="xone__subcmd__bench__subcmd__build"
                ;;
            xone__subcmd__bench,cold-sload)
                cmd="xone__subcmd__bench__subcmd__cold__subcmd__sload"
                ;;
            xone__subcmd__bench,help)
                cmd="xone__subcmd__bench__subcmd__help"
                ;;
            xone__subcmd__bench,sync)
                cmd="xone__subcmd__bench__subcmd__sync"
                ;;
            xone__subcmd__bench__subcmd__help,big-block)
                cmd="xone__subcmd__bench__subcmd__help__subcmd__big__subcmd__block"
                ;;
            xone__subcmd__bench__subcmd__help,build)
                cmd="xone__subcmd__bench__subcmd__help__subcmd__build"
                ;;
            xone__subcmd__bench__subcmd__help,cold-sload)
                cmd="xone__subcmd__bench__subcmd__help__subcmd__cold__subcmd__sload"
                ;;
            xone__subcmd__bench__subcmd__help,help)
                cmd="xone__subcmd__bench__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__bench__subcmd__help,sync)
                cmd="xone__subcmd__bench__subcmd__help__subcmd__sync"
                ;;
            xone__subcmd__db,analyze-code)
                cmd="xone__subcmd__db__subcmd__analyze__subcmd__code"
                ;;
            xone__subcmd__db,backup)
                cmd="xone__subcmd__db__subcmd__backup"
                ;;
            xone__subcmd__db,bloat)
                cmd="xone__subcmd__db__subcmd__bloat"
                ;;
            xone__subcmd__db,changes)
                cmd="xone__subcmd__db__subcmd__changes"
                ;;
            xone__subcmd__db,checksum)
                cmd="xone__subcmd__db__subcmd__checksum"
                ;;
            xone__subcmd__db,compact)
                cmd="xone__subcmd__db__subcmd__compact"
                ;;
            xone__subcmd__db,compact-code)
                cmd="xone__subcmd__db__subcmd__compact__subcmd__code"
                ;;
            xone__subcmd__db,compact-history)
                cmd="xone__subcmd__db__subcmd__compact__subcmd__history"
                ;;
            xone__subcmd__db,copy)
                cmd="xone__subcmd__db__subcmd__copy"
                ;;
            xone__subcmd__db,diff)
                cmd="xone__subcmd__db__subcmd__diff"
                ;;
            xone__subcmd__db,dump)
                cmd="xone__subcmd__db__subcmd__dump"
                ;;
            xone__subcmd__db,get)
                cmd="xone__subcmd__db__subcmd__get"
                ;;
            xone__subcmd__db,help)
                cmd="xone__subcmd__db__subcmd__help"
                ;;
            xone__subcmd__db,inspect)
                cmd="xone__subcmd__db__subcmd__inspect"
                ;;
            xone__subcmd__db,inspect-trie)
                cmd="xone__subcmd__db__subcmd__inspect__subcmd__trie"
                ;;
            xone__subcmd__db,metadata)
                cmd="xone__subcmd__db__subcmd__metadata"
                ;;
            xone__subcmd__db,orphans)
                cmd="xone__subcmd__db__subcmd__orphans"
                ;;
            xone__subcmd__db,ots-index)
                cmd="xone__subcmd__db__subcmd__ots__subcmd__index"
                ;;
            xone__subcmd__db,preimages)
                cmd="xone__subcmd__db__subcmd__preimages"
                ;;
            xone__subcmd__db,prune)
                cmd="xone__subcmd__db__subcmd__prune"
                ;;
            xone__subcmd__db,re-execute)
                cmd="xone__subcmd__db__subcmd__re__subcmd__execute"
                ;;
            xone__subcmd__db,reconstruct)
                cmd="xone__subcmd__db__subcmd__reconstruct"
                ;;
            xone__subcmd__db,recover)
                cmd="xone__subcmd__db__subcmd__recover"
                ;;
            xone__subcmd__db,restore)
                cmd="xone__subcmd__db__subcmd__restore"
                ;;
            xone__subcmd__db,reward-backfill)
                cmd="xone__subcmd__db__subcmd__reward__subcmd__backfill"
                ;;
            xone__subcmd__db,scrub)
                cmd="xone__subcmd__db__subcmd__scrub"
                ;;
            xone__subcmd__db,segments)
                cmd="xone__subcmd__db__subcmd__segments"
                ;;
            xone__subcmd__db,shadow-replay)
                cmd="xone__subcmd__db__subcmd__shadow__subcmd__replay"
                ;;
            xone__subcmd__db,stage-run)
                cmd="xone__subcmd__db__subcmd__stage__subcmd__run"
                ;;
            xone__subcmd__db,stats)
                cmd="xone__subcmd__db__subcmd__stats"
                ;;
            xone__subcmd__db,trie-stored)
                cmd="xone__subcmd__db__subcmd__trie__subcmd__stored"
                ;;
            xone__subcmd__db,unwind)
                cmd="xone__subcmd__db__subcmd__unwind"
                ;;
            xone__subcmd__db,usage)
                cmd="xone__subcmd__db__subcmd__usage"
                ;;
            xone__subcmd__db,verify-copy)
                cmd="xone__subcmd__db__subcmd__verify__subcmd__copy"
                ;;
            xone__subcmd__db,verify-state)
                cmd="xone__subcmd__db__subcmd__verify__subcmd__state"
                ;;
            xone__subcmd__db__subcmd__help,analyze-code)
                cmd="xone__subcmd__db__subcmd__help__subcmd__analyze__subcmd__code"
                ;;
            xone__subcmd__db__subcmd__help,backup)
                cmd="xone__subcmd__db__subcmd__help__subcmd__backup"
                ;;
            xone__subcmd__db__subcmd__help,bloat)
                cmd="xone__subcmd__db__subcmd__help__subcmd__bloat"
                ;;
            xone__subcmd__db__subcmd__help,changes)
                cmd="xone__subcmd__db__subcmd__help__subcmd__changes"
                ;;
            xone__subcmd__db__subcmd__help,checksum)
                cmd="xone__subcmd__db__subcmd__help__subcmd__checksum"
                ;;
            xone__subcmd__db__subcmd__help,compact)
                cmd="xone__subcmd__db__subcmd__help__subcmd__compact"
                ;;
            xone__subcmd__db__subcmd__help,compact-code)
                cmd="xone__subcmd__db__subcmd__help__subcmd__compact__subcmd__code"
                ;;
            xone__subcmd__db__subcmd__help,compact-history)
                cmd="xone__subcmd__db__subcmd__help__subcmd__compact__subcmd__history"
                ;;
            xone__subcmd__db__subcmd__help,copy)
                cmd="xone__subcmd__db__subcmd__help__subcmd__copy"
                ;;
            xone__subcmd__db__subcmd__help,diff)
                cmd="xone__subcmd__db__subcmd__help__subcmd__diff"
                ;;
            xone__subcmd__db__subcmd__help,dump)
                cmd="xone__subcmd__db__subcmd__help__subcmd__dump"
                ;;
            xone__subcmd__db__subcmd__help,get)
                cmd="xone__subcmd__db__subcmd__help__subcmd__get"
                ;;
            xone__subcmd__db__subcmd__help,help)
                cmd="xone__subcmd__db__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__help,inspect)
                cmd="xone__subcmd__db__subcmd__help__subcmd__inspect"
                ;;
            xone__subcmd__db__subcmd__help,inspect-trie)
                cmd="xone__subcmd__db__subcmd__help__subcmd__inspect__subcmd__trie"
                ;;
            xone__subcmd__db__subcmd__help,metadata)
                cmd="xone__subcmd__db__subcmd__help__subcmd__metadata"
                ;;
            xone__subcmd__db__subcmd__help,orphans)
                cmd="xone__subcmd__db__subcmd__help__subcmd__orphans"
                ;;
            xone__subcmd__db__subcmd__help,ots-index)
                cmd="xone__subcmd__db__subcmd__help__subcmd__ots__subcmd__index"
                ;;
            xone__subcmd__db__subcmd__help,preimages)
                cmd="xone__subcmd__db__subcmd__help__subcmd__preimages"
                ;;
            xone__subcmd__db__subcmd__help,prune)
                cmd="xone__subcmd__db__subcmd__help__subcmd__prune"
                ;;
            xone__subcmd__db__subcmd__help,re-execute)
                cmd="xone__subcmd__db__subcmd__help__subcmd__re__subcmd__execute"
                ;;
            xone__subcmd__db__subcmd__help,reconstruct)
                cmd="xone__subcmd__db__subcmd__help__subcmd__reconstruct"
                ;;
            xone__subcmd__db__subcmd__help,recover)
                cmd="xone__subcmd__db__subcmd__help__subcmd__recover"
                ;;
            xone__subcmd__db__subcmd__help,restore)
                cmd="xone__subcmd__db__subcmd__help__subcmd__restore"
                ;;
            xone__subcmd__db__subcmd__help,reward-backfill)
                cmd="xone__subcmd__db__subcmd__help__subcmd__reward__subcmd__backfill"
                ;;
            xone__subcmd__db__subcmd__help,scrub)
                cmd="xone__subcmd__db__subcmd__help__subcmd__scrub"
                ;;
            xone__subcmd__db__subcmd__help,segments)
                cmd="xone__subcmd__db__subcmd__help__subcmd__segments"
                ;;
            xone__subcmd__db__subcmd__help,shadow-replay)
                cmd="xone__subcmd__db__subcmd__help__subcmd__shadow__subcmd__replay"
                ;;
            xone__subcmd__db__subcmd__help,stage-run)
                cmd="xone__subcmd__db__subcmd__help__subcmd__stage__subcmd__run"
                ;;
            xone__subcmd__db__subcmd__help,stats)
                cmd="xone__subcmd__db__subcmd__help__subcmd__stats"
                ;;
            xone__subcmd__db__subcmd__help,trie-stored)
                cmd="xone__subcmd__db__subcmd__help__subcmd__trie__subcmd__stored"
                ;;
            xone__subcmd__db__subcmd__help,unwind)
                cmd="xone__subcmd__db__subcmd__help__subcmd__unwind"
                ;;
            xone__subcmd__db__subcmd__help,usage)
                cmd="xone__subcmd__db__subcmd__help__subcmd__usage"
                ;;
            xone__subcmd__db__subcmd__help,verify-copy)
                cmd="xone__subcmd__db__subcmd__help__subcmd__verify__subcmd__copy"
                ;;
            xone__subcmd__db__subcmd__help,verify-state)
                cmd="xone__subcmd__db__subcmd__help__subcmd__verify__subcmd__state"
                ;;
            xone__subcmd__db__subcmd__help__subcmd__ots__subcmd__index,build)
                cmd="xone__subcmd__db__subcmd__help__subcmd__ots__subcmd__index__subcmd__build"
                ;;
            xone__subcmd__db__subcmd__help__subcmd__preimages,export)
                cmd="xone__subcmd__db__subcmd__help__subcmd__preimages__subcmd__export"
                ;;
            xone__subcmd__db__subcmd__help__subcmd__preimages,import)
                cmd="xone__subcmd__db__subcmd__help__subcmd__preimages__subcmd__import"
                ;;
            xone__subcmd__db__subcmd__help__subcmd__segments,ls)
                cmd="xone__subcmd__db__subcmd__help__subcmd__segments__subcmd__ls"
                ;;
            xone__subcmd__db__subcmd__help__subcmd__segments,verify)
                cmd="xone__subcmd__db__subcmd__help__subcmd__segments__subcmd__verify"
                ;;
            xone__subcmd__db__subcmd__ots__subcmd__index,build)
                cmd="xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__build"
                ;;
            xone__subcmd__db__subcmd__ots__subcmd__index,help)
                cmd="xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help,build)
                cmd="xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help__subcmd__build"
                ;;
            xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help,help)
                cmd="xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__preimages,export)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__export"
                ;;
            xone__subcmd__db__subcmd__preimages,help)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__preimages,import)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__import"
                ;;
            xone__subcmd__db__subcmd__preimages__subcmd__help,export)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__db__subcmd__preimages__subcmd__help,help)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__preimages__subcmd__help,import)
                cmd="xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__import"
                ;;
            xone__subcmd__db__subcmd__segments,help)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__segments,ls)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__ls"
                ;;
            xone__subcmd__db__subcmd__segments,verify)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__verify"
                ;;
            xone__subcmd__db__subcmd__segments__subcmd__help,help)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__db__subcmd__segments__subcmd__help,ls)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__ls"
                ;;
            xone__subcmd__db__subcmd__segments__subcmd__help,verify)
                cmd="xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__verify"
                ;;
            xone__subcmd__evm,blocktest)
                cmd="xone__subcmd__evm__subcmd__blocktest"
                ;;
            xone__subcmd__evm,help)
                cmd="xone__subcmd__evm__subcmd__help"
                ;;
            xone__subcmd__evm,opcode-perf)
                cmd="xone__subcmd__evm__subcmd__opcode__subcmd__perf"
                ;;
            xone__subcmd__evm,run)
                cmd="xone__subcmd__evm__subcmd__run"
                ;;
            xone__subcmd__evm,statetest)
                cmd="xone__subcmd__evm__subcmd__statetest"
                ;;
            xone__subcmd__evm,t8n)
                cmd="xone__subcmd__evm__subcmd__t8n"
                ;;
            xone__subcmd__evm,t9n)
                cmd="xone__subcmd__evm__subcmd__t9n"
                ;;
            xone__subcmd__evm,transaction)
                cmd="xone__subcmd__evm__subcmd__t9n"
                ;;
            xone__subcmd__evm,witness)
                cmd="xone__subcmd__evm__subcmd__witness"
                ;;
            xone__subcmd__evm__subcmd__help,blocktest)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__blocktest"
                ;;
            xone__subcmd__evm__subcmd__help,help)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__evm__subcmd__help,opcode-perf)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__opcode__subcmd__perf"
                ;;
            xone__subcmd__evm__subcmd__help,run)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__run"
                ;;
            xone__subcmd__evm__subcmd__help,statetest)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__statetest"
                ;;
            xone__subcmd__evm__subcmd__help,t8n)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__t8n"
                ;;
            xone__subcmd__evm__subcmd__help,t9n)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__t9n"
                ;;
            xone__subcmd__evm__subcmd__help,witness)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__witness"
                ;;
            xone__subcmd__evm__subcmd__help__subcmd__witness,export)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__witness__subcmd__export"
                ;;
            xone__subcmd__evm__subcmd__help__subcmd__witness,replay)
                cmd="xone__subcmd__evm__subcmd__help__subcmd__witness__subcmd__replay"
                ;;
            xone__subcmd__evm__subcmd__witness,export)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__export"
                ;;
            xone__subcmd__evm__subcmd__witness,help)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__help"
                ;;
            xone__subcmd__evm__subcmd__witness,replay)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__replay"
                ;;
            xone__subcmd__evm__subcmd__witness__subcmd__help,export)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__evm__subcmd__witness__subcmd__help,help)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__evm__subcmd__witness__subcmd__help,replay)
                cmd="xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__replay"
                ;;
            xone__subcmd__help,account)
                cmd="xone__subcmd__help__subcmd__account"
                ;;
            xone__subcmd__help,attach)
                cmd="xone__subcmd__help__subcmd__attach"
                ;;
            xone__subcmd__help,bench)
                cmd="xone__subcmd__help__subcmd__bench"
                ;;
            xone__subcmd__help,checkconfig)
                cmd="xone__subcmd__help__subcmd__checkconfig"
                ;;
            xone__subcmd__help,completions)
                cmd="xone__subcmd__help__subcmd__completions"
                ;;
            xone__subcmd__help,config-diff)
                cmd="xone__subcmd__help__subcmd__config__subcmd__diff"
                ;;
            xone__subcmd__help,db)
                cmd="xone__subcmd__help__subcmd__db"
                ;;
            xone__subcmd__help,doctor)
                cmd="xone__subcmd__help__subcmd__doctor"
                ;;
            xone__subcmd__help,download-era)
                cmd="xone__subcmd__help__subcmd__download__subcmd__era"
                ;;
            xone__subcmd__help,download-erae)
                cmd="xone__subcmd__help__subcmd__download__subcmd__erae"
                ;;
            xone__subcmd__help,dumpconfig)
                cmd="xone__subcmd__help__subcmd__dumpconfig"
                ;;
            xone__subcmd__help,dumpgenesis)
                cmd="xone__subcmd__help__subcmd__dumpgenesis"
                ;;
            xone__subcmd__help,evm)
                cmd="xone__subcmd__help__subcmd__evm"
                ;;
            xone__subcmd__help,exit)
                cmd="xone__subcmd__help__subcmd__exit"
                ;;
            xone__subcmd__help,export)
                cmd="xone__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__help,export-era)
                cmd="xone__subcmd__help__subcmd__export__subcmd__era"
                ;;
            xone__subcmd__help,export-erae)
                cmd="xone__subcmd__help__subcmd__export__subcmd__erae"
                ;;
            xone__subcmd__help,genesis-hash)
                cmd="xone__subcmd__help__subcmd__genesis__subcmd__hash"
                ;;
            xone__subcmd__help,help)
                cmd="xone__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__help,import)
                cmd="xone__subcmd__help__subcmd__import"
                ;;
            xone__subcmd__help,import-era)
                cmd="xone__subcmd__help__subcmd__import__subcmd__era"
                ;;
            xone__subcmd__help,import-era-cl)
                cmd="xone__subcmd__help__subcmd__import__subcmd__era__subcmd__cl"
                ;;
            xone__subcmd__help,import-erae)
                cmd="xone__subcmd__help__subcmd__import__subcmd__erae"
                ;;
            xone__subcmd__help,init)
                cmd="xone__subcmd__help__subcmd__init"
                ;;
            xone__subcmd__help,init-state)
                cmd="xone__subcmd__help__subcmd__init__subcmd__state"
                ;;
            xone__subcmd__help,invariants)
                cmd="xone__subcmd__help__subcmd__invariants"
                ;;
            xone__subcmd__help,license)
                cmd="xone__subcmd__help__subcmd__license"
                ;;
            xone__subcmd__help,manpage)
                cmd="xone__subcmd__help__subcmd__manpage"
                ;;
            xone__subcmd__help,network)
                cmd="xone__subcmd__help__subcmd__network"
                ;;
            xone__subcmd__help,p2p)
                cmd="xone__subcmd__help__subcmd__p2p"
                ;;
            xone__subcmd__help,profile)
                cmd="xone__subcmd__help__subcmd__profile"
                ;;
            xone__subcmd__help,rpc)
                cmd="xone__subcmd__help__subcmd__rpc"
                ;;
            xone__subcmd__help,rpcdaemon)
                cmd="xone__subcmd__help__subcmd__rpcdaemon"
                ;;
            xone__subcmd__help,setup)
                cmd="xone__subcmd__help__subcmd__setup"
                ;;
            xone__subcmd__help,signer)
                cmd="xone__subcmd__help__subcmd__signer"
                ;;
            xone__subcmd__help,snapshot)
                cmd="xone__subcmd__help__subcmd__snapshot"
                ;;
            xone__subcmd__help,sync-status)
                cmd="xone__subcmd__help__subcmd__sync__subcmd__status"
                ;;
            xone__subcmd__help,tasks)
                cmd="xone__subcmd__help__subcmd__tasks"
                ;;
            xone__subcmd__help,upgrade)
                cmd="xone__subcmd__help__subcmd__upgrade"
                ;;
            xone__subcmd__help,verify)
                cmd="xone__subcmd__help__subcmd__verify"
                ;;
            xone__subcmd__help,version)
                cmd="xone__subcmd__help__subcmd__version"
                ;;
            xone__subcmd__help,wait-ready)
                cmd="xone__subcmd__help__subcmd__wait__subcmd__ready"
                ;;
            xone__subcmd__help,wallet-info)
                cmd="xone__subcmd__help__subcmd__wallet__subcmd__info"
                ;;
            xone__subcmd__help__subcmd__account,delete)
                cmd="xone__subcmd__help__subcmd__account__subcmd__delete"
                ;;
            xone__subcmd__help__subcmd__account,export)
                cmd="xone__subcmd__help__subcmd__account__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__account,import)
                cmd="xone__subcmd__help__subcmd__account__subcmd__import"
                ;;
            xone__subcmd__help__subcmd__account,import-keystore)
                cmd="xone__subcmd__help__subcmd__account__subcmd__import__subcmd__keystore"
                ;;
            xone__subcmd__help__subcmd__account,ledger-address)
                cmd="xone__subcmd__help__subcmd__account__subcmd__ledger__subcmd__address"
                ;;
            xone__subcmd__help__subcmd__account,ledger-sign)
                cmd="xone__subcmd__help__subcmd__account__subcmd__ledger__subcmd__sign"
                ;;
            xone__subcmd__help__subcmd__account,list)
                cmd="xone__subcmd__help__subcmd__account__subcmd__list"
                ;;
            xone__subcmd__help__subcmd__account,new)
                cmd="xone__subcmd__help__subcmd__account__subcmd__new"
                ;;
            xone__subcmd__help__subcmd__account,roles)
                cmd="xone__subcmd__help__subcmd__account__subcmd__roles"
                ;;
            xone__subcmd__help__subcmd__account,safety-export)
                cmd="xone__subcmd__help__subcmd__account__subcmd__safety__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__account,safety-import)
                cmd="xone__subcmd__help__subcmd__account__subcmd__safety__subcmd__import"
                ;;
            xone__subcmd__help__subcmd__account,update)
                cmd="xone__subcmd__help__subcmd__account__subcmd__update"
                ;;
            xone__subcmd__help__subcmd__account,verify-backup)
                cmd="xone__subcmd__help__subcmd__account__subcmd__verify__subcmd__backup"
                ;;
            xone__subcmd__help__subcmd__account,verify-export)
                cmd="xone__subcmd__help__subcmd__account__subcmd__verify__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__bench,big-block)
                cmd="xone__subcmd__help__subcmd__bench__subcmd__big__subcmd__block"
                ;;
            xone__subcmd__help__subcmd__bench,build)
                cmd="xone__subcmd__help__subcmd__bench__subcmd__build"
                ;;
            xone__subcmd__help__subcmd__bench,cold-sload)
                cmd="xone__subcmd__help__subcmd__bench__subcmd__cold__subcmd__sload"
                ;;
            xone__subcmd__help__subcmd__bench,sync)
                cmd="xone__subcmd__help__subcmd__bench__subcmd__sync"
                ;;
            xone__subcmd__help__subcmd__db,analyze-code)
                cmd="xone__subcmd__help__subcmd__db__subcmd__analyze__subcmd__code"
                ;;
            xone__subcmd__help__subcmd__db,backup)
                cmd="xone__subcmd__help__subcmd__db__subcmd__backup"
                ;;
            xone__subcmd__help__subcmd__db,bloat)
                cmd="xone__subcmd__help__subcmd__db__subcmd__bloat"
                ;;
            xone__subcmd__help__subcmd__db,changes)
                cmd="xone__subcmd__help__subcmd__db__subcmd__changes"
                ;;
            xone__subcmd__help__subcmd__db,checksum)
                cmd="xone__subcmd__help__subcmd__db__subcmd__checksum"
                ;;
            xone__subcmd__help__subcmd__db,compact)
                cmd="xone__subcmd__help__subcmd__db__subcmd__compact"
                ;;
            xone__subcmd__help__subcmd__db,compact-code)
                cmd="xone__subcmd__help__subcmd__db__subcmd__compact__subcmd__code"
                ;;
            xone__subcmd__help__subcmd__db,compact-history)
                cmd="xone__subcmd__help__subcmd__db__subcmd__compact__subcmd__history"
                ;;
            xone__subcmd__help__subcmd__db,copy)
                cmd="xone__subcmd__help__subcmd__db__subcmd__copy"
                ;;
            xone__subcmd__help__subcmd__db,diff)
                cmd="xone__subcmd__help__subcmd__db__subcmd__diff"
                ;;
            xone__subcmd__help__subcmd__db,dump)
                cmd="xone__subcmd__help__subcmd__db__subcmd__dump"
                ;;
            xone__subcmd__help__subcmd__db,get)
                cmd="xone__subcmd__help__subcmd__db__subcmd__get"
                ;;
            xone__subcmd__help__subcmd__db,inspect)
                cmd="xone__subcmd__help__subcmd__db__subcmd__inspect"
                ;;
            xone__subcmd__help__subcmd__db,inspect-trie)
                cmd="xone__subcmd__help__subcmd__db__subcmd__inspect__subcmd__trie"
                ;;
            xone__subcmd__help__subcmd__db,metadata)
                cmd="xone__subcmd__help__subcmd__db__subcmd__metadata"
                ;;
            xone__subcmd__help__subcmd__db,orphans)
                cmd="xone__subcmd__help__subcmd__db__subcmd__orphans"
                ;;
            xone__subcmd__help__subcmd__db,ots-index)
                cmd="xone__subcmd__help__subcmd__db__subcmd__ots__subcmd__index"
                ;;
            xone__subcmd__help__subcmd__db,preimages)
                cmd="xone__subcmd__help__subcmd__db__subcmd__preimages"
                ;;
            xone__subcmd__help__subcmd__db,prune)
                cmd="xone__subcmd__help__subcmd__db__subcmd__prune"
                ;;
            xone__subcmd__help__subcmd__db,re-execute)
                cmd="xone__subcmd__help__subcmd__db__subcmd__re__subcmd__execute"
                ;;
            xone__subcmd__help__subcmd__db,reconstruct)
                cmd="xone__subcmd__help__subcmd__db__subcmd__reconstruct"
                ;;
            xone__subcmd__help__subcmd__db,recover)
                cmd="xone__subcmd__help__subcmd__db__subcmd__recover"
                ;;
            xone__subcmd__help__subcmd__db,restore)
                cmd="xone__subcmd__help__subcmd__db__subcmd__restore"
                ;;
            xone__subcmd__help__subcmd__db,reward-backfill)
                cmd="xone__subcmd__help__subcmd__db__subcmd__reward__subcmd__backfill"
                ;;
            xone__subcmd__help__subcmd__db,scrub)
                cmd="xone__subcmd__help__subcmd__db__subcmd__scrub"
                ;;
            xone__subcmd__help__subcmd__db,segments)
                cmd="xone__subcmd__help__subcmd__db__subcmd__segments"
                ;;
            xone__subcmd__help__subcmd__db,shadow-replay)
                cmd="xone__subcmd__help__subcmd__db__subcmd__shadow__subcmd__replay"
                ;;
            xone__subcmd__help__subcmd__db,stage-run)
                cmd="xone__subcmd__help__subcmd__db__subcmd__stage__subcmd__run"
                ;;
            xone__subcmd__help__subcmd__db,stats)
                cmd="xone__subcmd__help__subcmd__db__subcmd__stats"
                ;;
            xone__subcmd__help__subcmd__db,trie-stored)
                cmd="xone__subcmd__help__subcmd__db__subcmd__trie__subcmd__stored"
                ;;
            xone__subcmd__help__subcmd__db,unwind)
                cmd="xone__subcmd__help__subcmd__db__subcmd__unwind"
                ;;
            xone__subcmd__help__subcmd__db,usage)
                cmd="xone__subcmd__help__subcmd__db__subcmd__usage"
                ;;
            xone__subcmd__help__subcmd__db,verify-copy)
                cmd="xone__subcmd__help__subcmd__db__subcmd__verify__subcmd__copy"
                ;;
            xone__subcmd__help__subcmd__db,verify-state)
                cmd="xone__subcmd__help__subcmd__db__subcmd__verify__subcmd__state"
                ;;
            xone__subcmd__help__subcmd__db__subcmd__ots__subcmd__index,build)
                cmd="xone__subcmd__help__subcmd__db__subcmd__ots__subcmd__index__subcmd__build"
                ;;
            xone__subcmd__help__subcmd__db__subcmd__preimages,export)
                cmd="xone__subcmd__help__subcmd__db__subcmd__preimages__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__db__subcmd__preimages,import)
                cmd="xone__subcmd__help__subcmd__db__subcmd__preimages__subcmd__import"
                ;;
            xone__subcmd__help__subcmd__db__subcmd__segments,ls)
                cmd="xone__subcmd__help__subcmd__db__subcmd__segments__subcmd__ls"
                ;;
            xone__subcmd__help__subcmd__db__subcmd__segments,verify)
                cmd="xone__subcmd__help__subcmd__db__subcmd__segments__subcmd__verify"
                ;;
            xone__subcmd__help__subcmd__evm,blocktest)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__blocktest"
                ;;
            xone__subcmd__help__subcmd__evm,opcode-perf)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__opcode__subcmd__perf"
                ;;
            xone__subcmd__help__subcmd__evm,run)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__run"
                ;;
            xone__subcmd__help__subcmd__evm,statetest)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__statetest"
                ;;
            xone__subcmd__help__subcmd__evm,t8n)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__t8n"
                ;;
            xone__subcmd__help__subcmd__evm,t9n)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__t9n"
                ;;
            xone__subcmd__help__subcmd__evm,witness)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__witness"
                ;;
            xone__subcmd__help__subcmd__evm__subcmd__witness,export)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__witness__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__evm__subcmd__witness,replay)
                cmd="xone__subcmd__help__subcmd__evm__subcmd__witness__subcmd__replay"
                ;;
            xone__subcmd__help__subcmd__network,down)
                cmd="xone__subcmd__help__subcmd__network__subcmd__down"
                ;;
            xone__subcmd__help__subcmd__network,init)
                cmd="xone__subcmd__help__subcmd__network__subcmd__init"
                ;;
            xone__subcmd__help__subcmd__network,shadowfork)
                cmd="xone__subcmd__help__subcmd__network__subcmd__shadowfork"
                ;;
            xone__subcmd__help__subcmd__network,status)
                cmd="xone__subcmd__help__subcmd__network__subcmd__status"
                ;;
            xone__subcmd__help__subcmd__network,up)
                cmd="xone__subcmd__help__subcmd__network__subcmd__up"
                ;;
            xone__subcmd__help__subcmd__p2p,body)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__body"
                ;;
            xone__subcmd__help__subcmd__p2p,bootnode)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__bootnode"
                ;;
            xone__subcmd__help__subcmd__p2p,check)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__check"
                ;;
            xone__subcmd__help__subcmd__p2p,header)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__header"
                ;;
            xone__subcmd__help__subcmd__p2p,key)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__key"
                ;;
            xone__subcmd__help__subcmd__p2p__subcmd__key,enode)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__key__subcmd__enode"
                ;;
            xone__subcmd__help__subcmd__p2p__subcmd__key,generate)
                cmd="xone__subcmd__help__subcmd__p2p__subcmd__key__subcmd__generate"
                ;;
            xone__subcmd__help__subcmd__profile,export)
                cmd="xone__subcmd__help__subcmd__profile__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__profile,import)
                cmd="xone__subcmd__help__subcmd__profile__subcmd__import"
                ;;
            xone__subcmd__help__subcmd__rpc,check)
                cmd="xone__subcmd__help__subcmd__rpc__subcmd__check"
                ;;
            xone__subcmd__help__subcmd__signer,clear-identity)
                cmd="xone__subcmd__help__subcmd__signer__subcmd__clear__subcmd__identity"
                ;;
            xone__subcmd__help__subcmd__signer,set-identity)
                cmd="xone__subcmd__help__subcmd__signer__subcmd__set__subcmd__identity"
                ;;
            xone__subcmd__help__subcmd__snapshot,checkpoint)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__checkpoint"
                ;;
            xone__subcmd__help__subcmd__snapshot,export)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__export"
                ;;
            xone__subcmd__help__subcmd__snapshot,export-genesis)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__export__subcmd__genesis"
                ;;
            xone__subcmd__help__subcmd__snapshot,fetch)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__fetch"
                ;;
            xone__subcmd__help__subcmd__snapshot,import)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__import"
                ;;
            xone__subcmd__help__subcmd__snapshot,manifest)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__manifest"
                ;;
            xone__subcmd__help__subcmd__snapshot,publish)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__publish"
                ;;
            xone__subcmd__help__subcmd__snapshot,seed)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__seed"
                ;;
            xone__subcmd__help__subcmd__snapshot,serve)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__serve"
                ;;
            xone__subcmd__help__subcmd__snapshot,verify)
                cmd="xone__subcmd__help__subcmd__snapshot__subcmd__verify"
                ;;
            xone__subcmd__help__subcmd__upgrade,prepare)
                cmd="xone__subcmd__help__subcmd__upgrade__subcmd__prepare"
                ;;
            xone__subcmd__help__subcmd__upgrade,rollback)
                cmd="xone__subcmd__help__subcmd__upgrade__subcmd__rollback"
                ;;
            xone__subcmd__help__subcmd__upgrade,run)
                cmd="xone__subcmd__help__subcmd__upgrade__subcmd__run"
                ;;
            xone__subcmd__help__subcmd__upgrade,status)
                cmd="xone__subcmd__help__subcmd__upgrade__subcmd__status"
                ;;
            xone__subcmd__help__subcmd__verify,stateless)
                cmd="xone__subcmd__help__subcmd__verify__subcmd__stateless"
                ;;
            xone__subcmd__network,down)
                cmd="xone__subcmd__network__subcmd__down"
                ;;
            xone__subcmd__network,help)
                cmd="xone__subcmd__network__subcmd__help"
                ;;
            xone__subcmd__network,init)
                cmd="xone__subcmd__network__subcmd__init"
                ;;
            xone__subcmd__network,shadowfork)
                cmd="xone__subcmd__network__subcmd__shadowfork"
                ;;
            xone__subcmd__network,status)
                cmd="xone__subcmd__network__subcmd__status"
                ;;
            xone__subcmd__network,up)
                cmd="xone__subcmd__network__subcmd__up"
                ;;
            xone__subcmd__network__subcmd__help,down)
                cmd="xone__subcmd__network__subcmd__help__subcmd__down"
                ;;
            xone__subcmd__network__subcmd__help,help)
                cmd="xone__subcmd__network__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__network__subcmd__help,init)
                cmd="xone__subcmd__network__subcmd__help__subcmd__init"
                ;;
            xone__subcmd__network__subcmd__help,shadowfork)
                cmd="xone__subcmd__network__subcmd__help__subcmd__shadowfork"
                ;;
            xone__subcmd__network__subcmd__help,status)
                cmd="xone__subcmd__network__subcmd__help__subcmd__status"
                ;;
            xone__subcmd__network__subcmd__help,up)
                cmd="xone__subcmd__network__subcmd__help__subcmd__up"
                ;;
            xone__subcmd__p2p,body)
                cmd="xone__subcmd__p2p__subcmd__body"
                ;;
            xone__subcmd__p2p,bootnode)
                cmd="xone__subcmd__p2p__subcmd__bootnode"
                ;;
            xone__subcmd__p2p,check)
                cmd="xone__subcmd__p2p__subcmd__check"
                ;;
            xone__subcmd__p2p,header)
                cmd="xone__subcmd__p2p__subcmd__header"
                ;;
            xone__subcmd__p2p,help)
                cmd="xone__subcmd__p2p__subcmd__help"
                ;;
            xone__subcmd__p2p,key)
                cmd="xone__subcmd__p2p__subcmd__key"
                ;;
            xone__subcmd__p2p__subcmd__help,body)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__body"
                ;;
            xone__subcmd__p2p__subcmd__help,bootnode)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__bootnode"
                ;;
            xone__subcmd__p2p__subcmd__help,check)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__check"
                ;;
            xone__subcmd__p2p__subcmd__help,header)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__header"
                ;;
            xone__subcmd__p2p__subcmd__help,help)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__p2p__subcmd__help,key)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__key"
                ;;
            xone__subcmd__p2p__subcmd__help__subcmd__key,enode)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__key__subcmd__enode"
                ;;
            xone__subcmd__p2p__subcmd__help__subcmd__key,generate)
                cmd="xone__subcmd__p2p__subcmd__help__subcmd__key__subcmd__generate"
                ;;
            xone__subcmd__p2p__subcmd__key,enode)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__enode"
                ;;
            xone__subcmd__p2p__subcmd__key,generate)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__generate"
                ;;
            xone__subcmd__p2p__subcmd__key,help)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__help"
                ;;
            xone__subcmd__p2p__subcmd__key__subcmd__help,enode)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__enode"
                ;;
            xone__subcmd__p2p__subcmd__key__subcmd__help,generate)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__generate"
                ;;
            xone__subcmd__p2p__subcmd__key__subcmd__help,help)
                cmd="xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__profile,export)
                cmd="xone__subcmd__profile__subcmd__export"
                ;;
            xone__subcmd__profile,help)
                cmd="xone__subcmd__profile__subcmd__help"
                ;;
            xone__subcmd__profile,import)
                cmd="xone__subcmd__profile__subcmd__import"
                ;;
            xone__subcmd__profile__subcmd__help,export)
                cmd="xone__subcmd__profile__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__profile__subcmd__help,help)
                cmd="xone__subcmd__profile__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__profile__subcmd__help,import)
                cmd="xone__subcmd__profile__subcmd__help__subcmd__import"
                ;;
            xone__subcmd__rpc,check)
                cmd="xone__subcmd__rpc__subcmd__check"
                ;;
            xone__subcmd__rpc,help)
                cmd="xone__subcmd__rpc__subcmd__help"
                ;;
            xone__subcmd__rpc__subcmd__help,check)
                cmd="xone__subcmd__rpc__subcmd__help__subcmd__check"
                ;;
            xone__subcmd__rpc__subcmd__help,help)
                cmd="xone__subcmd__rpc__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__signer,clear-identity)
                cmd="xone__subcmd__signer__subcmd__clear__subcmd__identity"
                ;;
            xone__subcmd__signer,help)
                cmd="xone__subcmd__signer__subcmd__help"
                ;;
            xone__subcmd__signer,set-identity)
                cmd="xone__subcmd__signer__subcmd__set__subcmd__identity"
                ;;
            xone__subcmd__signer__subcmd__help,clear-identity)
                cmd="xone__subcmd__signer__subcmd__help__subcmd__clear__subcmd__identity"
                ;;
            xone__subcmd__signer__subcmd__help,help)
                cmd="xone__subcmd__signer__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__signer__subcmd__help,set-identity)
                cmd="xone__subcmd__signer__subcmd__help__subcmd__set__subcmd__identity"
                ;;
            xone__subcmd__snapshot,checkpoint)
                cmd="xone__subcmd__snapshot__subcmd__checkpoint"
                ;;
            xone__subcmd__snapshot,export)
                cmd="xone__subcmd__snapshot__subcmd__export"
                ;;
            xone__subcmd__snapshot,export-genesis)
                cmd="xone__subcmd__snapshot__subcmd__export__subcmd__genesis"
                ;;
            xone__subcmd__snapshot,fetch)
                cmd="xone__subcmd__snapshot__subcmd__fetch"
                ;;
            xone__subcmd__snapshot,help)
                cmd="xone__subcmd__snapshot__subcmd__help"
                ;;
            xone__subcmd__snapshot,import)
                cmd="xone__subcmd__snapshot__subcmd__import"
                ;;
            xone__subcmd__snapshot,manifest)
                cmd="xone__subcmd__snapshot__subcmd__manifest"
                ;;
            xone__subcmd__snapshot,publish)
                cmd="xone__subcmd__snapshot__subcmd__publish"
                ;;
            xone__subcmd__snapshot,seed)
                cmd="xone__subcmd__snapshot__subcmd__seed"
                ;;
            xone__subcmd__snapshot,serve)
                cmd="xone__subcmd__snapshot__subcmd__serve"
                ;;
            xone__subcmd__snapshot,verify)
                cmd="xone__subcmd__snapshot__subcmd__verify"
                ;;
            xone__subcmd__snapshot__subcmd__help,checkpoint)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__checkpoint"
                ;;
            xone__subcmd__snapshot__subcmd__help,export)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__export"
                ;;
            xone__subcmd__snapshot__subcmd__help,export-genesis)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__export__subcmd__genesis"
                ;;
            xone__subcmd__snapshot__subcmd__help,fetch)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__fetch"
                ;;
            xone__subcmd__snapshot__subcmd__help,help)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__snapshot__subcmd__help,import)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__import"
                ;;
            xone__subcmd__snapshot__subcmd__help,manifest)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__manifest"
                ;;
            xone__subcmd__snapshot__subcmd__help,publish)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__publish"
                ;;
            xone__subcmd__snapshot__subcmd__help,seed)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__seed"
                ;;
            xone__subcmd__snapshot__subcmd__help,serve)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__serve"
                ;;
            xone__subcmd__snapshot__subcmd__help,verify)
                cmd="xone__subcmd__snapshot__subcmd__help__subcmd__verify"
                ;;
            xone__subcmd__upgrade,help)
                cmd="xone__subcmd__upgrade__subcmd__help"
                ;;
            xone__subcmd__upgrade,prepare)
                cmd="xone__subcmd__upgrade__subcmd__prepare"
                ;;
            xone__subcmd__upgrade,rollback)
                cmd="xone__subcmd__upgrade__subcmd__rollback"
                ;;
            xone__subcmd__upgrade,run)
                cmd="xone__subcmd__upgrade__subcmd__run"
                ;;
            xone__subcmd__upgrade,status)
                cmd="xone__subcmd__upgrade__subcmd__status"
                ;;
            xone__subcmd__upgrade__subcmd__help,help)
                cmd="xone__subcmd__upgrade__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__upgrade__subcmd__help,prepare)
                cmd="xone__subcmd__upgrade__subcmd__help__subcmd__prepare"
                ;;
            xone__subcmd__upgrade__subcmd__help,rollback)
                cmd="xone__subcmd__upgrade__subcmd__help__subcmd__rollback"
                ;;
            xone__subcmd__upgrade__subcmd__help,run)
                cmd="xone__subcmd__upgrade__subcmd__help__subcmd__run"
                ;;
            xone__subcmd__upgrade__subcmd__help,status)
                cmd="xone__subcmd__upgrade__subcmd__help__subcmd__status"
                ;;
            xone__subcmd__verify,help)
                cmd="xone__subcmd__verify__subcmd__help"
                ;;
            xone__subcmd__verify,stateless)
                cmd="xone__subcmd__verify__subcmd__stateless"
                ;;
            xone__subcmd__verify__subcmd__help,help)
                cmd="xone__subcmd__verify__subcmd__help__subcmd__help"
                ;;
            xone__subcmd__verify__subcmd__help,stateless)
                cmd="xone__subcmd__verify__subcmd__help__subcmd__stateless"
                ;;
            *)
                ;;
        esac
    done

    case "${cmd}" in
        xone)
            opts="-V -h --datadir --datadir.ancient --datadir.staging --networkid --syncmode --synctarget --exitwhensynced --halt.block --halt.time --snap.pins --snap.gap-rpc --snap.beacon --era.path --era.url --beacon.light --beacon.checkpoint --beacon.light.head --beacon.api.header --light --light.checkpoint --light.upstream --state.disk --sync.overlap --gcmode --minimal --cache --cache.nocap --witness.precompute --witness.keep --cache.prewarm-pool --cpu-cores --db.max-size --db.growth-step --db.page-size --db.readahead --db.segment-readers --prune --history.transactions --history.pre-merge --history.chain --state.scheme --history.bodies --history.receipts --history.logs --history.bodies-from --history.epoch-backfill --history.receipts-from --history.retain-logs --snapshot.chunk-bytes --history.state --history.tx-state --store-reward --ots.index --ots.index.frames --trace.store --trace.store.blocks --trace.store.types --history.serve --history.serve-pin --snapshot.serve --snapshot.serve-file --snapshot.serve-token-file --snapshot.serve-max --snapshot.serve-chain-id --snapshot.serve-anchor --snapshot.serve-state-root --snapshot.serve-pins --snapshot.fallback-providers --snapshot.checkpoint --snapshot.checkpoint-quorum --snapshot.discover --history.preimages --port --discovery.port --maxpeers --nodiscover --discovery.v4.standard --discovery.v5 --discovery.v4 --snap.offer2 --snap.v2 --p2p.addr --p2p.maxupload --p2p.asmap --p2p.proxy --p2p.onlynet --p2p.inbound-per-prefix --p2p.outbound-per-group --netrestrict --peers.file --p2p.nodrop --peers.nopersist --permissions.nodes --builder.disallow --permissions.accounts --nat --bootnodes --discovery.dns --eth.requiredblocks --identity --http --graphql --exec.parallel --vmtrace --vmtrace.jsonconfig --debug.rpc-consensus-url --snapshot.interval --snapshot.dir --snapshot.keep --snapshot.background-verify --db.autocompact --prune.trigger.free-space --prune.trigger.cooldown --db.autocompact.interval --rpc.state-service --rpc.state-token --http.addr --http.port --http.api --http.corsdomain --http.vhosts --http.tls.cert --http.tls.key --http.tls.clientca --ws --ws.addr --ws.port --ws.api --ws.origins --ws.tls.cert --ws.tls.key --ws.tls.clientca --http.rpcprefix --ws.rpcprefix --ws.compression --rpc.jwtsecret --rpc.historical --rpc.txforward --rpc.txforward.local --rpc.acl --authrpc.addr --authrpc.port --authrpc.vhosts --authrpc.jwtsecret --authrpc.ipc --authrpc.ipcpath --ipcdisable --ipcpath --ipc.api --pidfile --mine --mine.shadow --miner.etherbase --unlock --password --keystore --signer.remote --signer.address --signer.timeout --signer.retries --signer.tls-ca --signer.tls-cert --signer.tls-key --signer.tls-key-password --signer.token-file --signer.allow-http --miner.quietwindow --miner.handover --miner.gaslimit --miner.gasfloor --builder.extradata --ethstats --ethstats.allow-plaintext --verbosity --log.format --log.file --log.file.max-size --log.file.max-files --log.file.compress --log.journald --log.journald.filter --log.stdout.verbosity --log.stdout.vmodule --log.vmodule --debug.logslowblock --tracing.otlp --logs.otlp --logs.otlp.filter --tracing.otlp.queue --override.genesis --chainspec --shadow-replay --shadow-replay.expect --chainspec.update --xdcmainnet --apothem --xdcdevnet --net2040 --network --chain --config --metrics --metrics.addr --metrics.port --metrics.compat --metrics.categories --metrics.readyz.maxheadage --dev --dev.fork --dev.fork-block --dev.fork-tx --dev.fork-tx-after --dev.fork-cache --dev.period --dev.accounts --dev.mnemonic --dev.seed --dev.alloc --dev.connection-file --dev.order --dev.hardfork --dev.balance --dev.explorer --dev.explorer.addr --dev.explorer.port --metrics.push.url --metrics.push.job --metrics.push.interval --metrics.influxdb.endpoint --metrics.influxdb.database --metrics.influxdb.username --metrics.influxdb.password --metrics.influxdb.tags --metrics.influxdbv2 --metrics.influxdb.token --metrics.influxdb.organization --metrics.influxdb.bucket --kafka.brokers --kafka.topic --kafka.checkpoint --rpc.record --pprof --pprof.addr --pprof.port --pprof.push.url --pprof.push.interval --mcp --mcp.addr --mcp.port --ui --ui.addr --ui.port --ui.allow-remote --ui.vhosts --rpc.gascap --rpc.txfeecap --rpc.rangelimit --rpc.logs.maxresults --rpc.trace.maxitems --gpo.blocks --gpo.percentile --gpo.maxprice --gpo.ignoreprice --rpc.bucket.burst --rpc.bucket.rate --rpc.bucket.global.burst --rpc.bucket.global.rate --rpc.bucket.scope --rpc.class.concurrency --rpc.allow-unprotected-txs --rpc.xdc-prefix --rpc.slow --rpc.evmtimeout --rpc.batch-request-limit --rpc.batch-response-max-size --txpool.pricelimit --txpool.pricebump --txpool.accountslots --txpool.globalslots --txpool.accountqueue --txpool.globalqueue --txpool.lifetime --txpool.filter --txpool.locals --txpool.priority-senders --txpool.nolocals --txpool.censor.detect --txpool.censor.addresses --txpool.censor.blocks --txpool.journal --blobpool.datacap --blobpool.maxperaccount --txpool.rejournal --txpool.ingress --txpool.gossip --txpool.gossip.mode --txpool.nolocalgossip --version --help tasks version setup profile dumpconfig config-diff license doctor checkconfig init import export bench import-era download-era init-state export-era import-erae import-era-cl download-erae export-erae snapshot account db evm p2p network sync-status verify invariants wallet-info rpc attach rpcdaemon upgrade signer exit wait-ready dumpgenesis completions manpage genesis-hash help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 1 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir.ancient)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir.staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --networkid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --syncmode)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --synctarget)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --exitwhensynced)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --halt.block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --halt.time)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snap.pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snap.gap-rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snap.beacon)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --era.path)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --era.url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --beacon.light)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --beacon.checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --beacon.light.head)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --beacon.api.header)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --light)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --light.checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --light.upstream)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.disk)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sync.overlap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gcmode)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --minimal)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cache)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cache.nocap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --witness.precompute)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --witness.keep)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cache.prewarm-pool)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cpu-cores)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.growth-step)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.page-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.readahead)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.segment-readers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --prune)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.transactions)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.pre-merge)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.chain)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.scheme)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.bodies)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.receipts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.logs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.bodies-from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.epoch-backfill)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.receipts-from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.retain-logs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.chunk-bytes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.state)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.tx-state)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --store-reward)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ots.index)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ots.index.frames)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --trace.store)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --trace.store.blocks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --trace.store.types)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.serve)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.serve-pin)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-token-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-max)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-anchor)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-state-root)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.serve-pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.fallback-providers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.checkpoint-quorum)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.discover)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.preimages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discovery.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maxpeers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --nodiscover)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discovery.v4.standard)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discovery.v5)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discovery.v4)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snap.offer2)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snap.v2)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.maxupload)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.asmap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.proxy)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.onlynet)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.inbound-per-prefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.outbound-per-group)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --netrestrict)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --peers.file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --p2p.nodrop)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --peers.nopersist)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --permissions.nodes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --builder.disallow)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --permissions.accounts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --nat)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --bootnodes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discovery.dns)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --eth.requiredblocks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --identity)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --graphql)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --exec.parallel)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --vmtrace)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --vmtrace.jsonconfig)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --debug.rpc-consensus-url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.dir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.keep)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot.background-verify)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.autocompact)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --prune.trigger.free-space)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --prune.trigger.cooldown)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --db.autocompact.interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.state-service)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.state-token)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.api)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.corsdomain)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.vhosts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.tls.cert)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.tls.key)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.tls.clientca)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.api)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.origins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.tls.cert)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.tls.key)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.tls.clientca)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.rpcprefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.rpcprefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ws.compression)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.jwtsecret)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.historical)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.txforward)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.txforward.local)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.acl)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.vhosts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.jwtsecret)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.ipc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --authrpc.ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcdisable)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipc.api)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pidfile)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --mine)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --mine.shadow)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --miner.etherbase)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --unlock)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keystore)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.remote)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.retries)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.tls-ca)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.tls-cert)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.tls-key)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.tls-key-password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.token-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --signer.allow-http)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --miner.quietwindow)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --miner.handover)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --miner.gaslimit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --miner.gasfloor)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --builder.extradata)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ethstats)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ethstats.allow-plaintext)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --verbosity)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.format)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.file.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.file.max-files)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.file.compress)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.journald)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.journald.filter)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.stdout.verbosity)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.stdout.vmodule)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --log.vmodule)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --debug.logslowblock)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --tracing.otlp)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --logs.otlp)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --logs.otlp.filter)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --tracing.otlp.queue)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --override.genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --shadow-replay)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --shadow-replay.expect)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec.update)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --xdcmainnet)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --apothem)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --xdcdevnet)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --net2040)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.compat)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.categories)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.readyz.maxheadage)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.fork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.fork-block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.fork-tx)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.fork-tx-after)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.fork-cache)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.period)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.accounts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.mnemonic)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.seed)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.alloc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.connection-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.order)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.hardfork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.balance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.explorer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.explorer.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --dev.explorer.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.push.url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.push.job)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.push.interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.endpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.database)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.username)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.tags)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdbv2)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.token)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.organization)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --metrics.influxdb.bucket)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --kafka.brokers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --kafka.topic)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --kafka.checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.record)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pprof)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pprof.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pprof.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pprof.push.url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pprof.push.interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --mcp)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --mcp.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --mcp.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ui)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ui.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ui.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ui.allow-remote)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ui.vhosts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.gascap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.txfeecap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.rangelimit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.logs.maxresults)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.trace.maxitems)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gpo.blocks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gpo.percentile)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gpo.maxprice)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gpo.ignoreprice)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.bucket.burst)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.bucket.rate)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.bucket.global.burst)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.bucket.global.rate)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.bucket.scope)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.class.concurrency)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.allow-unprotected-txs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.xdc-prefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.slow)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.evmtimeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.batch-request-limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.batch-response-max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.pricelimit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.pricebump)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.accountslots)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.globalslots)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.accountqueue)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.globalqueue)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.lifetime)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.filter)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.locals)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.priority-senders)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.nolocals)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.censor.detect)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.censor.addresses)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.censor.blocks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.journal)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --blobpool.datacap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --blobpool.maxperaccount)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.rejournal)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.ingress)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.gossip)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.gossip.mode)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txpool.nolocalgossip)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --version)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                -V)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account)
            opts="-h --help list roles export verify-export ledger-address ledger-sign verify-backup new import import-keystore delete update safety-export safety-import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__delete)
            opts="-h --address --backup --apply --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --backup)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__export)
            opts="-h --out --address --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help)
            opts="list roles export verify-export ledger-address ledger-sign verify-backup new import import-keystore delete update safety-export safety-import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__delete)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__import__subcmd__keystore)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__ledger__subcmd__address)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__ledger__subcmd__sign)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__list)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__new)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__roles)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__safety__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__safety__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__update)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__verify__subcmd__backup)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__help__subcmd__verify__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__import)
            opts="-h --password --lightkdf --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__import__subcmd__keystore)
            opts="-h --password --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__ledger__subcmd__address)
            opts="-h --path --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --path)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__ledger__subcmd__sign)
            opts="-h --tx --path --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --tx)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --path)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__list)
            opts="-h --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__new)
            opts="-h --password --lightkdf --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__roles)
            opts="-h --etherbase --password --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --etherbase)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__safety__subcmd__export)
            opts="-h --address --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__safety__subcmd__import)
            opts="-h --address --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__update)
            opts="-h --password --new-password --lightkdf --datadir --keydir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --new-password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keydir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__verify__subcmd__backup)
            opts="-h --password --address --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__account__subcmd__verify__subcmd__export)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__attach)
            opts="-h --datadir --ipcpath --rpc --exec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --exec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench)
            opts="-h --help sync big-block cold-sload build help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__big__subcmd__block)
            opts="-h --from --merge --count --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --merge)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --count)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__build)
            opts="-h --preset --txs --senders --iterations --warmup --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --preset)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --txs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --senders)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --iterations)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --warmup)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__cold__subcmd__sload)
            opts="-h --datadir --blocks --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --blocks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help)
            opts="sync big-block cold-sload build help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help__subcmd__big__subcmd__block)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help__subcmd__build)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help__subcmd__cold__subcmd__sload)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__help__subcmd__sync)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__bench__subcmd__sync)
            opts="-h --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__checkconfig)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__completions)
            opts="-h --help bash zsh fish"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__config__subcmd__diff)
            opts="-h --from --to --save --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db)
            opts="-h --help stats metadata dump bloat segments inspect checksum get compact-history compact copy backup restore verify-copy recover compact-code analyze-code unwind reconstruct prune stage-run ots-index scrub re-execute reward-backfill shadow-replay verify-state orphans usage preimages inspect-trie trie-stored changes diff help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__analyze__subcmd__code)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__backup)
            opts="-h --from --to --part-mb --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --part-mb)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__bloat)
            opts="-h --datadir --accounts --slots-per-account --seed --gas-limit --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --accounts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --slots-per-account)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --seed)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gas-limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__changes)
            opts="-h --datadir --address --slot --from --to --limit --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --slot)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__checksum)
            opts="-h --datadir --table --from --to --limit --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --table)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__compact)
            opts="-h --datadir --keep-old --if-due --interval --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__compact__subcmd__code)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__compact__subcmd__history)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__copy)
            opts="-h --datadir --to --chain-id --online --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__diff)
            opts="-h --left --right --table --from --to --max-diffs --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --left)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --right)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --table)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-diffs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__dump)
            opts="-h --datadir --out --start --limit --nocode --nostorage --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --start)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__get)
            opts="-h --datadir --table --key --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --table)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --key)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help)
            opts="stats metadata dump bloat segments inspect checksum get compact-history compact copy backup restore verify-copy recover compact-code analyze-code unwind reconstruct prune stage-run ots-index scrub re-execute reward-backfill shadow-replay verify-state orphans usage preimages inspect-trie trie-stored changes diff help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__analyze__subcmd__code)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__backup)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__bloat)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__changes)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__checksum)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__compact)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__compact__subcmd__code)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__compact__subcmd__history)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__copy)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__diff)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__dump)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__get)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__inspect)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__inspect__subcmd__trie)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__metadata)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__orphans)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__ots__subcmd__index)
            opts="build"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__ots__subcmd__index__subcmd__build)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__preimages)
            opts="export import"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__preimages__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__preimages__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__prune)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__re__subcmd__execute)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__reconstruct)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__recover)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__restore)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__reward__subcmd__backfill)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__scrub)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__segments)
            opts="ls verify"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__segments__subcmd__ls)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__segments__subcmd__verify)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__shadow__subcmd__replay)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__stage__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__stats)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__trie__subcmd__stored)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__unwind)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__usage)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__verify__subcmd__copy)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__help__subcmd__verify__subcmd__state)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__inspect)
            opts="-h --datadir --table --prefix --limit --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --table)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --prefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__inspect__subcmd__trie)
            opts="-h --datadir --top --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --top)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__metadata)
            opts="-h --datadir --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__orphans)
            opts="-h --datadir --code --sample --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sample)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__ots__subcmd__index)
            opts="-h --help build help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__build)
            opts="-h --datadir --ots.index.frames --rebuild --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help)
            opts="build help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help__subcmd__build)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__ots__subcmd__index__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages)
            opts="-h --help export import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__export)
            opts="-h --datadir --out --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__help)
            opts="export import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__help__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__preimages__subcmd__import)
            opts="-h --datadir --in --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__prune)
            opts="-h --datadir --history.bodies --history.receipts --history.logs --network --chain --test.headers-below --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.bodies)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.receipts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --history.logs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet net2040" -- "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -W "mainnet sepolia hoodi" -- "${cur}"))
                    return 0
                    ;;
                --test.headers-below)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__re__subcmd__execute)
            opts="-h --datadir --from --to --tasks --chunk --genesis --chainspec --network --chain --keep-going --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --tasks)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chunk)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet net2040" -- "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -W "mainnet sepolia hoodi" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__reconstruct)
            opts="-h --datadir --from --to --batch --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --batch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__recover)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__restore)
            opts="-h --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__reward__subcmd__backfill)
            opts="-h --datadir --from --to --overwrite --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__scrub)
            opts="-h --datadir --limit --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments)
            opts="-h --help ls verify help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__help)
            opts="ls verify help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__ls)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__help__subcmd__verify)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__ls)
            opts="-h --datadir --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__segments__subcmd__verify)
            opts="-h --datadir --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__shadow__subcmd__replay)
            opts="-h --datadir --candidate --from --to --out --expect --fail-on-unexplained --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --candidate)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --expect)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__stage__subcmd__run)
            opts="-h --datadir --copy --stage --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --copy)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --stage)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__stats)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__trie__subcmd__stored)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__unwind)
            opts="-h --datadir --to --network --chain --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet net2040" -- "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -W "mainnet sepolia hoodi" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__usage)
            opts="-h --datadir --datadir.ancient --path --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir.ancient)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --path)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__verify__subcmd__copy)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__db__subcmd__verify__subcmd__state)
            opts="-h --datadir --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__doctor)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__download__subcmd__era)
            opts="-h --download.max-size --epoch --block --checksums --import --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --epoch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checksums)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__download__subcmd__erae)
            opts="-h --download.max-size --epoch --block --checksums --import --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --epoch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checksums)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__dumpconfig)
            opts="-h --schema --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__dumpgenesis)
            opts="-h --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm)
            opts="-h --help t8n statetest blocktest t9n transaction run witness opcode-perf help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__blocktest)
            opts="-h --state.chainid --state.eth --exec.parallel --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help)
            opts="t8n statetest blocktest t9n run witness opcode-perf help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__blocktest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__opcode__subcmd__perf)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__statetest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__t8n)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__t9n)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__witness)
            opts="export replay"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__witness__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__help__subcmd__witness__subcmd__replay)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__opcode__subcmd__perf)
            opts="-h --corpus --repeats --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --corpus)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --repeats)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__run)
            opts="-h --codefile --input --gas --value --sender --receiver --chain --block --fork --create --trace --bench --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --codefile)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --input)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gas)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --value)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sender)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --receiver)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --fork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__statetest)
            opts="-h --state.chainid --state.eth --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__t8n)
            opts="-h --input.alloc --input.env --input.txs --state.fork --state.chainid --state.reward --output.basedir --output.result --output.alloc --state.eth --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --input.alloc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --input.env)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --input.txs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.fork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.reward)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --output.basedir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --output.result)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --output.alloc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__t9n)
            opts="-h --state.chainid --state.eth --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness)
            opts="-h --help export replay help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__export)
            opts="-h --input.alloc --input.env --input.txs --state.fork --state.chainid --output --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --input.alloc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --input.env)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --input.txs)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.fork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --output)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__help)
            opts="export replay help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__help__subcmd__replay)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__evm__subcmd__witness__subcmd__replay)
            opts="-h --input --state.fork --state.chainid --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --input)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.fork)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state.chainid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__exit)
            opts="-h --wait-for-restart-window --min-idle --timeout --interval --datadir --ipcpath --pid --dry-run --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --min-idle)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pid)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__export)
            opts="-h --input --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --input)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__export__subcmd__era)
            opts="-h --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__export__subcmd__erae)
            opts="-h --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__genesis__subcmd__hash)
            opts="-h --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help)
            opts="tasks version setup profile dumpconfig config-diff license doctor checkconfig init import export bench import-era download-era init-state export-era import-erae import-era-cl download-erae export-erae snapshot account db evm p2p network sync-status verify invariants wallet-info rpc attach rpcdaemon upgrade signer exit wait-ready dumpgenesis completions manpage genesis-hash help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account)
            opts="list roles export verify-export ledger-address ledger-sign verify-backup new import import-keystore delete update safety-export safety-import"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__delete)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__import__subcmd__keystore)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__ledger__subcmd__address)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__ledger__subcmd__sign)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__list)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__new)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__roles)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__safety__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__safety__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__update)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__verify__subcmd__backup)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__account__subcmd__verify__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__attach)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__bench)
            opts="sync big-block cold-sload build"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__bench__subcmd__big__subcmd__block)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__bench__subcmd__build)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__bench__subcmd__cold__subcmd__sload)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__bench__subcmd__sync)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__checkconfig)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__completions)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__config__subcmd__diff)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db)
            opts="stats metadata dump bloat segments inspect checksum get compact-history compact copy backup restore verify-copy recover compact-code analyze-code unwind reconstruct prune stage-run ots-index scrub re-execute reward-backfill shadow-replay verify-state orphans usage preimages inspect-trie trie-stored changes diff"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__analyze__subcmd__code)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__backup)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__bloat)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__changes)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__checksum)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__compact)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__compact__subcmd__code)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__compact__subcmd__history)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__copy)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__diff)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__dump)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__get)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__inspect)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__inspect__subcmd__trie)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__metadata)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__orphans)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__ots__subcmd__index)
            opts="build"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__ots__subcmd__index__subcmd__build)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__preimages)
            opts="export import"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__preimages__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__preimages__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__prune)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__re__subcmd__execute)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__reconstruct)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__recover)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__restore)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__reward__subcmd__backfill)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__scrub)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__segments)
            opts="ls verify"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__segments__subcmd__ls)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__segments__subcmd__verify)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__shadow__subcmd__replay)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__stage__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__stats)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__trie__subcmd__stored)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__unwind)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__usage)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__verify__subcmd__copy)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__db__subcmd__verify__subcmd__state)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__doctor)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__download__subcmd__era)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__download__subcmd__erae)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__dumpconfig)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__dumpgenesis)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm)
            opts="t8n statetest blocktest t9n run witness opcode-perf"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__blocktest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__opcode__subcmd__perf)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__statetest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__t8n)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__t9n)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__witness)
            opts="export replay"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__witness__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__evm__subcmd__witness__subcmd__replay)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__exit)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__export__subcmd__era)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__export__subcmd__erae)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__genesis__subcmd__hash)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__import__subcmd__era)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__import__subcmd__era__subcmd__cl)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__import__subcmd__erae)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__init)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__init__subcmd__state)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__invariants)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__license)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__manpage)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network)
            opts="init shadowfork up status down"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network__subcmd__down)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network__subcmd__init)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network__subcmd__shadowfork)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__network__subcmd__up)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p)
            opts="key header body check bootnode"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__body)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__bootnode)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__check)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__header)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__key)
            opts="generate enode"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__key__subcmd__enode)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__p2p__subcmd__key__subcmd__generate)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__profile)
            opts="export import"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__profile__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__profile__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__rpc)
            opts="check"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__rpc__subcmd__check)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__rpcdaemon)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__setup)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__signer)
            opts="set-identity clear-identity"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__signer__subcmd__clear__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__signer__subcmd__set__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot)
            opts="export-genesis export import publish serve checkpoint verify manifest seed fetch"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__checkpoint)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__export__subcmd__genesis)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__fetch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__manifest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__publish)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__seed)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__serve)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__snapshot__subcmd__verify)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__sync__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__tasks)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__upgrade)
            opts="prepare status rollback run"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__upgrade__subcmd__prepare)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__upgrade__subcmd__rollback)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__upgrade__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__upgrade__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__verify)
            opts="stateless"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__verify__subcmd__stateless)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__version)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__wait__subcmd__ready)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__help__subcmd__wallet__subcmd__info)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__import)
            opts="-h --verify-only --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__import__subcmd__era)
            opts="-h --download.max-size --accumulators --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --accumulators)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__import__subcmd__era__subcmd__cl)
            opts="-h --from --to --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__import__subcmd__erae)
            opts="-h --download.max-size --from --to --checksums --remote-url --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checksums)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --remote-url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__init)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__init__subcmd__state)
            opts="-h --block --receipts --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --receipts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__invariants)
            opts="-h --rpc --block --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --block)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__license)
            opts="-h --notices --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__manpage)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network)
            opts="-h --help init shadowfork up status down help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__down)
            opts="-h --out --purge --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help)
            opts="init shadowfork up status down help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__down)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__init)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__shadowfork)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__help__subcmd__up)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__init)
            opts="-h --out --masternodes --period --chain-id --base-port --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --masternodes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --period)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --base-port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__shadowfork)
            opts="-h --source --out --masternodes --period --chain-id --base-port --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --source)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --masternodes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --period)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --base-port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__status)
            opts="-h --out --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__network__subcmd__up)
            opts="-h --out --bin --timeout --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --bin)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p)
            opts="-h --help key header body check bootnode help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__body)
            opts="-h --enode --chain --network --timeout --rlp --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --enode)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -W "mainnet sepolia hoodi" -- "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__bootnode)
            opts="-h --nodekey --addr --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --nodekey)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__check)
            opts="-h --network --datadir --timeout --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__header)
            opts="-h --enode --chain --network --timeout --rlp --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --enode)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain)
                    COMPREPLY=($(compgen -W "mainnet sepolia hoodi" -- "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help)
            opts="key header body check bootnode help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__body)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__bootnode)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__check)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__header)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__key)
            opts="generate enode"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__key__subcmd__enode)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__help__subcmd__key__subcmd__generate)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key)
            opts="-h --help generate enode help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__enode)
            opts="-h --nodekey --ip --port --discport --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --nodekey)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ip)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --discport)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__generate)
            opts="-h --out --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__help)
            opts="generate enode help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__enode)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__generate)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__p2p__subcmd__key__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 5 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile)
            opts="-h --help export import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__export)
            opts="-h --config --out --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__help)
            opts="export import help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__help__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__profile__subcmd__import)
            opts="-h --in --out --set --allow-missing --force --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --set)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpc)
            opts="-h --help check help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpc__subcmd__check)
            opts="-h --rpc --chain-id --network --require --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --require)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpc__subcmd__help)
            opts="check help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpc__subcmd__help__subcmd__check)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpc__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__rpcdaemon)
            opts="-h --rpc.state-url --rpc.state-token --datadir --http.addr --http.port --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc.state-url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rpc.state-token)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http.port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__setup)
            opts="-h --network --role --install --datadir --workspace --http-addr --http-port --yes --dry-run --plain --events --lang --accept-unqualified --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --role)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --install)
                    COMPREPLY=($(compgen -W "bare systemd docker" -- "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --workspace)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http-addr)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --http-port)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --events)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --lang)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer)
            opts="-h --help set-identity clear-identity help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__clear__subcmd__identity)
            opts="-h --datadir --ipcpath --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__help)
            opts="set-identity clear-identity help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__help__subcmd__clear__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__help__subcmd__set__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__signer__subcmd__set__subcmd__identity)
            opts="-h --password --address --handover --datadir --ipcpath --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --password)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --address)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --handover)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ipcpath)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot)
            opts="-h --help export-genesis export import publish serve checkpoint verify manifest seed fetch help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__checkpoint)
            opts="-h --fallback-providers --checkpoint --quorum --discover --token-file --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --fallback-providers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --quorum)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --token-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__export)
            opts="-h --datadir --out --at --max-age --network --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --at)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__export__subcmd__genesis)
            opts="-h --datadir --out --at --chain-id --validators --period --max-accounts --forks-out --network --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --at)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --validators)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --period)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-accounts)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --forks-out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__fetch)
            opts="-h --torrent --info-hash --out --pins --staging --max-age-cap --download.max-size --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --torrent)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --info-hash)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age-cap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help)
            opts="export-genesis export import publish serve checkpoint verify manifest seed fetch help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__checkpoint)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__export)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__export__subcmd__genesis)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__fetch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__import)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__manifest)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__publish)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__seed)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__serve)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__help__subcmd__verify)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__import)
            opts="-h --datadir --in --download.max-size --fallback-providers --checkpoint --quorum --discover --token-file --seed --checksum --pins --staging --datadir.staging --max-age-cap --network --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --download.max-size)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --fallback-providers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checkpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --quorum)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --token-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --seed)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checksum)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir.staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age-cap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__manifest)
            opts="-h --in --out --url --piece-len --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --out)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --piece-len)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__publish)
            opts="-h --datadir --endpoint --bucket --prefix --region --credentials-file --part-bytes --allow-insecure-http --at --max-age --network --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --endpoint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --bucket)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --prefix)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --region)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --credentials-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --part-bytes)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --at)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__seed)
            opts="-h --torrent --file --listen --max-conns --unchoke --peer-rate --total-rate --announce-staging --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --torrent)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --listen)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-conns)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --unchoke)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --peer-rate)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --total-rate)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --announce-staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__serve)
            opts="-h --in --listen --token-file --chain-id --anchor --state-root --pins --max --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --listen)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --token-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --anchor)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state-root)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__snapshot__subcmd__verify)
            opts="-h --in --checksum --pins --staging --max-age-cap --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --in)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --checksum)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pins)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age-cap)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__sync__subcmd__status)
            opts="-h --rpc --interval --count --max-age --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --count)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --max-age)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__tasks)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade)
            opts="-h --help prepare status rollback run help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help)
            opts="prepare status rollback run help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help__subcmd__prepare)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help__subcmd__rollback)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help__subcmd__run)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__help__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__prepare)
            opts="-h --at --name --sums --sig --pubkey --gpg --keyring --sha256 --datadir --force --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --at)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --name)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sums)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sig)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --pubkey)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --keyring)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --sha256)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__rollback)
            opts="-h --datadir --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__run)
            opts="-h --datadir --bin --auto-rollback --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --bin)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__upgrade__subcmd__status)
            opts="-h --datadir --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --datadir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__verify)
            opts="-h --help stateless help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__verify__subcmd__help)
            opts="stateless help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__verify__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__verify__subcmd__help__subcmd__stateless)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__verify__subcmd__stateless)
            opts="-h --rpc --witness-rpc --anchor --from --to --data-dir --block-list --tls-ca --code-cache-mb --rps --workers --timeout --report --state --follow --poll --no-seal-check --network --genesis --chainspec --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --witness-rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --anchor)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --from)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --data-dir)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --block-list)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --tls-ca)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --code-cache-mb)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rps)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --workers)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --report)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --state)
                    COMPREPLY=($(compgen -W "witness proofs" -- "${cur}"))
                    return 0
                    ;;
                --poll)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet net2040" -- "${cur}"))
                    return 0
                    ;;
                --genesis)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chainspec)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__version)
            opts="-h --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__wait__subcmd__ready)
            opts="-h --rpc --readyz --chain-id --network --timeout --interval --json --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --readyz)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                --timeout)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --interval)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        xone__subcmd__wallet__subcmd__info)
            opts="-h --rpc --public-url --chain-id --network --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --rpc)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --public-url)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --chain-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --network)
                    COMPREPLY=($(compgen -W "mainnet apothem devnet devnet551 net2040" -- "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
    esac
}

if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -F _xone -o nosort -o bashdefault -o default xone
else
    complete -F _xone -o bashdefault -o default xone
fi
