#!/bin/bash
# github_recon.sh - Tool per OSINT e reconnaissance su GitHub
# Autorizzato per penetration testing su asset autorizzati
# Requisiti: curl, jq (sudo apt install curl jq)

# Colori per output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Banner
echo -e "${BLUE}"
echo "  ██████  ██ ████████ ██   ██ ██    ██ ██████  ███████  ██████  ██████  ███    ██ "
echo " ██       ██    ██    ██   ██ ██    ██ ██   ██ ██      ██      ██    ██ ████   ██ "
echo " ██   ███ ██    ██    ███████ ██    ██ ██████  █████   ██      ██    ██ ██ ██  ██ "
echo " ██    ██ ██    ██    ██   ██ ██    ██ ██   ██ ██      ██      ██    ██ ██  ██ ██ "
echo "  ██████  ██    ██    ██   ██  ██████  ██   ██ ███████  ██████  ██████  ██   ████ "
echo -e "${NC}"
echo -e "${YELLOW}=== GitHub Recon Tool per Penetration Testing ===${NC}"
echo "Autorizzato per testing di sicurezza su asset di proprietà"
echo

# Variabili globali
OUTPUT_DIR="github_recon_$(date +%Y%m%d_%H%M%S)"
RATE_LIMIT_REMAINING=""
RATE_LIMIT_RESET=""

# Funzione per controllare rate limit
check_rate_limit() {
    echo -e "${YELLOW}[INFO]${NC} Controllo rate limit GitHub API..."
    local response=$(curl -s https://api.github.com/rate_limit)
    RATE_LIMIT_REMAINING=$(echo "$response" | jq -r '.resources.core.remaining')
    RATE_LIMIT_RESET=$(echo "$response" | jq -r '.resources.core.reset')
    local reset_time=$(date -d @"$RATE_LIMIT_RESET" '+%H:%M:%S' 2>/dev/null || echo "$RATE_LIMIT_RESET")
    
    echo -e "${GREEN}[OK]${NC} Richieste rimanenti: $RATE_LIMIT_REMAINING"
    echo -e "${GREEN}[OK]${NC} Reset alle: $reset_time"
    echo
}

# Funzione per ricerca repository
search_repositories() {
    local query="$1"
    echo -e "${YELLOW}[INFO]${NC} Ricerca repository per: $query"
    
    curl -s "https://api.github.com/search/repositories?q=$query&per_page=100" | jq -r '
        .items[] | 
        "\(.full_name) | ⭐ \(.stargazers_count) | 🍴 \(.forks_count) | \(.description // "Nessuna descrizione") | \(.html_url)"
    ' 2>/dev/null
    
    if [[ $? -ne 0 ]]; then
        echo -e "${RED}[ERRORE]${NC} Problema nella ricerca repository"
    fi
    echo
}

# Funzione per enumerare repository di un utente/organizzazione
enumerate_repos() {
    local target="$1"
    local type="$2"  # users o orgs
    local output_file="$OUTPUT_DIR/${target}_repos.txt"
    
    echo -e "${YELLOW}[INFO]${NC} Enumerazione repository di $target..."
    mkdir -p "$OUTPUT_DIR"
    
    curl -s "https://api.github.com/$type/$target/repos?per_page=100&page=1" | jq -r '
        if type == "array" then .[] else empty end |
        "\(.name) | \(.private) | \(.fork) | \(.html_url) | \(.description // "Nessuna descrizione")"
    ' > "$output_file"
    
    if [[ -s "$output_file" ]]; then
        echo -e "${GREEN}[OK]${NC} Trovati $(wc -l < "$output_file") repository"
        echo "Risultati salvati in: $output_file"
        cat "$output_file"
    else
        echo -e "${RED}[ERRORE]${NC} Nessun repository trovato per $target"
    fi
    echo
}

# Funzione per cercare segreti/API key nei repository
search_secrets() {
    local query="$1"
    local output_file="$OUTPUT_DIR/secrets_${query//\//_}.txt"
    
    echo -e "${YELLOW}[INFO]${NC} Ricerca segreti e credenziali per: $query"
    mkdir -p "$OUTPUT_DIR"
    
    # Pattern comuni per segreti
    local patterns=(
        "api.eyJ"  # JWT token
        "-----BEGIN"  # Chiavi private
        "AKIA[0-9A-Z]{16}"  # AWS Access Key
        "sk_live_"  # Stripe live key
        "pk_live_"  # Stripe live publishable
        "ghp_"  # GitHub personal access token
        "gho_"  # GitHub OAuth token
        "xoxb-"  # Slack bot token
        "xoxp-"  # Slack user token
        "xfp-"   # Slack webhook
        "AIza[0-9A-Za-z_-]{35}"  # Google API key
    )
    
    for pattern in "${patterns[@]}"; do
        curl -s "https://api.github.com/search/code?q=$query+$pattern&per_page=50" | jq -r '
            .items[] |
            "\(.repository.full_name) | \(.path) | \(.html_url)"
        ' 2>/dev/null >> "$output_file"
    done
    
    if [[ -s "$output_file" ]]; then
        sort -u "$output_file" -o "$output_file"
        echo -e "${GREEN}[OK]${NC} Trovati $(wc -l < "$output_file") potenziali segreti"
        echo "Risultati salvati in: $output_file"
        cat "$output_file"
    else
        echo -e "${GREEN}[OK]${NC} Nessun segreto trovato per $query"
    fi
    echo
}

# Funzione per analizzare commit sospetti
analyze_commits() {
    local repo="$1"
    local output_file="$OUTPUT_DIR/${repo//\//_}_commits.txt"
    
    echo -e "${YELLOW}[INFO]${NC} Analisi commit recenti per: $repo"
    mkdir -p "$OUTPUT_DIR"
    
    curl -s "https://api.github.com/repos/$repo/commits?per_page=30" | jq -r '
        .[] |
        "\(.sha[0:7]) | \(.commit.author.name) | \(.commit.author.email) | \(.commit.message | split("\n")[0]) | \(.html_url)"
    ' > "$output_file"
    
    if [[ -s "$output_file" ]]; then
        echo -e "${GREEN}[OK]${NC} Ultimi 30 commit:"
        cat "$output_file"
        echo "Risultati salvati in: $output_file"
    else
        echo -e "${RED}[ERRORE]${NC} Nessun commit trovato per $repo"
    fi
    echo
}

# Funzione per dump di file sensibili comuni
dump_sensitive_files() {
    local repo="$1"
    local output_dir="$OUTPUT_DIR/${repo//\//_}_files"
    
    echo -e "${YELLOW}[INFO]${NC} Ricerca file sensibili in: $repo"
    mkdir -p "$output_dir"
    
    # Lista di file sensibili comuni
    local sensitive_files=(
        ".env" ".env.production" ".env.dev"
        "config.php" "wp-config.php"
        "credentials.yml" "credentials.json"
        ".gitignore" ".gitconfig"
        "Dockerfile" "docker-compose.yml"
        "Makefile" "package.json"
        "Pipfile" "requirements.txt"
        "Gemfile" "Gemfile.lock"
        "composer.json" "composer.lock"
        "id_rsa" "id_rsa.pub"
        "aws.yml" "aws.json"
        "credentials" "secret"
        "database.yml" "database.php"
        "appsettings.json" "web.config"
        "kubeconfig" ".kube/config"
    )
    
    for file in "${sensitive_files[@]}"; do
        local result=$(curl -s "https://api.github.com/repos/$repo/contents/$file" 2>/dev/null)
        if echo "$result" | jq -e '.type == "file"' > /dev/null 2>&1; then
            local download_url=$(echo "$result" | jq -r '.download_url')
            local ext="${file##*.}"
            mkdir -p "$output_dir/$(dirname "$file")"
            curl -sL "$download_url" -o "$output_dir/$file" 2>/dev/null
            echo -e "${GREEN}[TROVATO]${NC} $file -> salvato in $output_dir/$file"
        fi
    done
    
    echo -e "${GREEN}[OK]${NC} Scan completato. File salvati in: $output_dir"
    echo
}

# Funzione per cercare dipendenze vulnerabili
check_vulnerable_deps() {
    local repo="$1"
    local output_file="$OUTPUT_DIR/${repo//\//_}_deps.txt"
    
    echo -e "${YELLOW}[INFO]${NC} Analisi dipendenze per: $repo"
    mkdir -p "$OUTPUT_DIR"
    
    # Cerca file di dipendenze comuni
    echo "=== File di dipendenze trovati ===" > "$output_file"
    echo "Repository: $repo" >> "$output_file"
    echo "----------------------------------------" >> "$output_file"
    
    local dep_files=(
        "package.json" "package-lock.json"
        "requirements.txt" "Pipfile"
        "Gemfile" "Gemfile.lock"
        "composer.json" "composer.lock"
        "go.mod" "go.sum"
        "Cargo.toml" "Cargo.lock"
    )
    
    for file in "${dep_files[@]}"; do
        local result=$(curl -s "https://api.github.com/repos/$repo/contents/$file" 2>/dev/null)
        if echo "$result" | jq -e '.type == "file"' > /dev/null 2>&1; then
            echo -e "${GREEN}[TROVATO]${NC} $file"
            echo "$file" >> "$output_file"
        fi
    done
    
    echo -e "${GREEN}[OK]${NC} Report salvato in: $output_file"
    echo
}

# Funzione per scaricare repository completo
clone_repository() {
    local repo="$1"
    local dest="$OUTPUT_DIR/$(echo "$repo" | tr '/' '_')"
    
    echo -e "${YELLOW}[INFO]${NC} Clonazione repository: $repo"
    mkdir -p "$OUTPUT_DIR"
    
    if git clone "https://github.com/$repo.git" "$dest" 2>/dev/null; then
        echo -e "${GREEN}[OK]${NC} Repository clonato in: $dest"
        echo -e "${YELLOW}[INFO]${NC} Dimensione: $(du -sh "$dest" | cut -f1)"
    else
        echo -e "${RED}[ERRORE]${NC} Clonazione fallita per $repo"
    fi
    echo
}

# Menu principale
main_menu() {
    while true; do
        echo -e "${BLUE}╔══════════════════════════════════════════╗${NC}"
        echo -e "${BLUE}║         GITHUB RECON MENU               ║${NC}"
        echo -e "${BLUE}╚══════════════════════════════════════════╝${NC}"
        echo "1.  Controlla Rate Limit API"
        echo "2.  Ricerca repository (query)"
        echo "3.  Enumera repository utente"
        echo "4.  Enumera repository organizzazione"
        echo "5.  Cerca segreti/API key"
        echo "6.  Analizza commit recenti"
        echo "7.  Dump file sensibili"
        echo "8.  Analizza dipendenze"
        echo "9.  Clona repository"
        echo "10. Ricerca avanzata (Google dork su GitHub)"
        echo "11. Esci"
        echo
        read -p "Seleziona opzione [1-11]: " choice
        echo
        
        case $choice in
            1)
                check_rate_limit
                ;;
            2)
                read -p "Inserisci query di ricerca: " query
                search_repositories "$query"
                ;;
            3)
                read -p "Inserisci username GitHub: " username
                enumerate_repos "$username" "users"
                ;;
            4)
                read -p "Inserisci nome organizzazione: " org
                enumerate_repos "$org" "orgs"
                ;;
            5)
                read -p "Inserisci query per ricerca segreti (es. company, domain): " query
                search_secrets "$query"
                ;;
            6)
                read -p "Inserisci repository (es. utente/repo): " repo
                analyze_commits "$repo"
                ;;
            7)
                read -p "Inserisci repository (es. utente/repo): " repo
                dump_sensitive_files "$repo"
                ;;
            8)
                read -p "Inserisci repository (es. utente/repo): " repo
                check_vulnerable_deps "$repo"
                ;;
            9)
                read -p "Inserisci repository da clonare (es. utente/repo): " repo
                clone_repository "$repo"
                ;;
            10)
                echo -e "${YELLOW}[INFO]${NC} Ricerca avanzata con pattern GitHub"
                read -p "Inserisci termine di ricerca: " term
                search_repositories "$term+in:name,description,readme"
                ;;
            11)
                echo -e "${GREEN}[FINE]${NC} Arrivederci!"
                echo "Report generati in: $OUTPUT_DIR"
                exit 0
                ;;
            *)
                echo -e "${RED}[ERRORE]${NC} Opzione non valida"
                ;;
        esac
        
        echo
        read -p "Premi Invio per continuare..."
        echo
    done
}

# Verifica dipendenze
echo -e "${YELLOW}[CHECK]${NC} Verifica dipendenze..."
for cmd in curl jq; do
    if ! command -v "$cmd" &> /dev/null; then
        echo -e "${RED}[ERRORE]${NC} $cmd non installato."
        echo "Installa con: sudo apt install $cmd"
        exit 1
    fi
done
echo -e "${GREEN}[OK]${NC} Tutte le dipendenze presenti"
echo

# Setup directory output
mkdir -p "$OUTPUT_DIR"
echo -e "${GREEN}[OK]${NC} Directory output creata: $OUTPUT_DIR"
echo

# Avvio
check_rate_limit
main_menu
