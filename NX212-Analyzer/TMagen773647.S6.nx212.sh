#!/bin/bash

# Student Name: Haim Biton
# Student Code: S6
# Class Code: TMagen773647
# Lecturer: Eliran Berkovich
# Course: Windows Forensics - NX212
#
# Additional feature: Evidence Integrity Verification
# SHA-256 hashes are compared before and after analysis
# to detect changes to the original evidence.

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$BASE_DIR/$(basename "${BASH_SOURCE[0]}")"
VOL="$BASE_DIR/tools/volatility_2.5_linux_x64"
RESULTS_DIR="$BASE_DIR/results"

errors=0
start_time=$SECONDS

profile="N/A"
pcap_status="Not found"
pcap_packets=0
pcap_size=0
keyword_count=0
exe_count=0
carved_count=0
bulk_count=0
process_count=0
connection_count=0
registry_count=0
hash_status="FAIL"

bulk_status="Not run"
strings_status="Not run"
binwalk_status="Not run"
carving_status="Not run"
memory_status="Not run"

bulk_time=0
strings_time=0
disk_time=0
memory_time=0

# Check root permissions
check_root() {
    if [[ $EUID -ne 0 ]]; then
        read -r -p "Run as root? (Y/N): " answer

        case "$answer" in
            [Yy])
                exec sudo /bin/bash "$SCRIPT_PATH"
                ;;
            *)
                echo "Exiting."
                exit 1
                ;;
        esac
    fi

    echo -e "${GREEN}[OK] Root access${NC}"
}

# Ask for an evidence file
check_file() {
    read -r -p "Enter evidence file path: " file_path

    if [[ ! -f "$file_path" || ! -r "$file_path" ]]; then
        echo -e "${RED}File not found or unreadable.${NC}"
        exit 1
    fi

    file_path=$(realpath -- "$file_path")

    echo -e "${GREEN}[OK] Evidence file found${NC}"
}

# Select the type of analysis
select_type() {
    echo "1) Disk analysis"
    echo "2) Memory analysis"
    read -r -p "Choose: " choice

    case "$choice" in
        1) analysis_type="Disk" ;;
        2) analysis_type="Memory" ;;
        *)
            echo "Invalid choice."
            exit 1
            ;;
    esac
}

# Install forensic tools if missing
check_tools() {
    local tools=(
        "bulk_extractor:bulk-extractor"
        "binwalk:binwalk"
        "foremost:foremost"
        "strings:binutils"
        "file:file"
        "sha256sum:coreutils"
        "zip:zip"
        "capinfos:wireshark-common"
    )

    local item cmd package
    local updated=0

    for item in "${tools[@]}"; do
        cmd="${item%%:*}"
        package="${item#*:}"

        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "Missing tool: $cmd"

            if [[ $updated -eq 0 ]]; then
                apt-get update || exit 1
                updated=1
            fi

            apt-get install -y "$package" || {
                echo "Installation failed: $package"
                exit 1
            }
        fi
    done

    if [[ "$analysis_type" == "Memory" ]]; then
        if [[ ! -x "$VOL" ]]; then
            echo -e "${RED}Volatility executable not found.${NC}"
            exit 1
        fi
    fi

    echo -e "${GREEN}[OK] Required tools${NC}"
}

# Create a separate output directory
prepare_output() {
    local run_id
    run_id="$(date +%Y%m%d_%H%M%S)_$$"

    OUTPUT="$RESULTS_DIR/$run_id"
    mkdir -p "$OUTPUT" || exit 1

    REPORT="$OUTPUT/report.txt"
    ARCHIVE="$OUTPUT/analysis.zip"
}

# Calculate initial evidence hash
hash_before() {
    hash_start=$(sha256sum -- "$file_path" | awk '{print $1}')

    if [[ -z "$hash_start" ]]; then
        echo "Initial SHA-256 failed."
        exit 1
    fi
}

# Extract forensic data using Bulk Extractor
bulk_analysis() {
    local start=$SECONDS

    if bulk_extractor -o "$OUTPUT/bulk" "$file_path" \
        > "$OUTPUT/bulk_log.txt" 2>&1; then
        bulk_status="OK"
    else
        bulk_status="FAILED"
        errors=$((errors + 1))
    fi

    if [[ -d "$OUTPUT/bulk" ]]; then
        bulk_count=$(find "$OUTPUT/bulk" -type f ! -empty |
            wc -l)
    fi

    bulk_time=$((SECONDS - start))

    echo "[$bulk_status] Bulk Extractor"
}

# Search for extracted network traffic
network_analysis() {
    local pcap
    local count

    pcap=$(find "$OUTPUT/bulk" -type f \
        -iname '*.pcap' -size +24c \
        -print -quit 2>/dev/null)

    if [[ -n "$pcap" ]]; then
        pcap_size=$(stat -c %s "$pcap")

        count=$(capinfos -c "$pcap" 2>/dev/null |
            awk -F: '/Number of packets:/ {
                gsub(/[^0-9]/, "", $2)
                print $2
            }')

        if [[ "$count" =~ ^[0-9]+$ ]] &&
           (( count > 0 )); then

            pcap_status="Found"
            pcap_packets="$count"
            pcap_location="${pcap#"$OUTPUT/"}"
        else
            pcap_status="No valid packets confirmed"
        fi
    fi

    echo "[OK] Network checked"
}

# Extract strings and search keywords
strings_analysis() {
    local start=$SECONDS
    local keywords="$BASE_DIR/keywords.txt"

    if [[ ! -f "$keywords" ]]; then
        printf '%s\n' \
            password username login admin secret \
            > "$keywords"
    fi

    if strings -a "$file_path" \
        > "$OUTPUT/strings_all.txt"; then

        grep -iFf "$keywords" "$OUTPUT/strings_all.txt" \
            > "$OUTPUT/keyword_matches.txt" || true

        grep -iE '[[:alnum:]_.\\/-]+\.exe' \
            "$OUTPUT/strings_all.txt" \
            > "$OUTPUT/executable_mentions.txt" || true

        keyword_count=$(wc -l < "$OUTPUT/keyword_matches.txt")
exe_count=$(wc -l < "$OUTPUT/executable_mentions.txt")

        strings_status="OK"
    else
        strings_status="FAILED"
        errors=$((errors + 1))
    fi

    strings_time=$((SECONDS - start))

    echo "[$strings_status] Strings"
}

# Analyze disk signatures and carve files
disk_analysis() {
    local start=$SECONDS

    mkdir -p "$OUTPUT/disk"

    if binwalk "$file_path" \
        > "$OUTPUT/disk/binwalk.txt" 2>&1; then
        binwalk_status="OK"
    else
        binwalk_status="FAILED"
        errors=$((errors + 1))
    fi

    if foremost -i "$file_path" \
        -o "$OUTPUT/disk/carved" \
        > "$OUTPUT/disk/foremost_log.txt" 2>&1; then
        carving_status="OK"
    else
        carving_status="FAILED"
        errors=$((errors + 1))
    fi

    if [[ -d "$OUTPUT/disk/carved" ]]; then
        (
            cd "$OUTPUT/disk/carved" || exit 1
            find . -type f ! -name audit.txt |
                sort
        ) > "$OUTPUT/disk/extracted_files.txt"

        carved_count=$(wc -l < "$OUTPUT/disk/extracted_files.txt")
    else
        touch "$OUTPUT/disk/extracted_files.txt"
    fi

    disk_time=$((SECONDS - start))

    echo "[$carving_status] Disk carving: $carved_count files"
}

# Identify memory profile using Volatility 2
detect_profile() {
    local suggestions
    local sp3

    if ! "$VOL" -f "$file_path" imageinfo \
        > "$OUTPUT/memory/imageinfo.txt" 2>&1; then
        return 1
    fi

    suggestions=$(grep 'Suggested Profile(s)' \
        "$OUTPUT/memory/imageinfo.txt")

    profile=$(echo "$suggestions" |
        sed -n 's/.*Suggested Profile(s) *: *\([^, (]*\).*/\1/p')

    # Prefer SP3 if the image identifies Service Pack 3
    if grep -q 'Image Type (Service Pack) *: 3' \
        "$OUTPUT/memory/imageinfo.txt"; then

        sp3=$(echo "$suggestions" |
            grep -oE 'Win[A-Za-z0-9]*SP3[A-Za-z0-9]*' |
            head -n 1)

        if [[ -n "$sp3" ]]; then
            profile="$sp3"
        fi
    fi

    [[ -n "$profile" ]]
}

# Run a Volatility plugin
run_volatility() {
    local plugin="$1"

    if ! "$VOL" -f "$file_path" \
        --profile="$profile" "$plugin" \
        > "$OUTPUT/memory/$plugin.txt" 2>&1; then

        echo "$plugin failed" \
            >> "$OUTPUT/memory/errors.txt"

        errors=$((errors + 1))
    fi
}

# Count Volatility result rows
count_volatility() {
    local filename="$1"

    if [[ -f "$OUTPUT/memory/$filename" ]]; then
        awk '
            $1 ~ /^0x[0-9a-fA-F]+$/ { count++ }
            END { print count+0 }
        ' "$OUTPUT/memory/$filename"
    else
        echo 0
    fi
}

# Analyze processes, connections and registry
memory_analysis() {
    local start=$SECONDS
    local errors_before=$errors

    mkdir -p "$OUTPUT/memory"

    if ! detect_profile; then
        memory_status="FAILED"
        errors=$((errors + 1))
        memory_time=$((SECONDS - start))
        echo "[FAILED] Memory profile detection"
        return
    fi

    run_volatility pslist
    run_volatility psscan
    run_volatility connscan
    run_volatility sockets
    run_volatility hivelist

    process_count=$(count_volatility pslist.txt)
    connection_count=$(count_volatility connscan.txt)
    registry_count=$(count_volatility hivelist.txt)

    if [[ $errors -eq $errors_before ]]; then
        memory_status="OK"
    else
        memory_status="PARTIAL"
    fi

    memory_time=$((SECONDS - start))

    echo "[$memory_status] Volatility: $profile"
}

# Verify evidence integrity after analysis
hash_after() {
    hash_end=$(sha256sum -- "$file_path" |
        awk '{print $1}')

    if [[ -n "$hash_end" &&
          "$hash_start" == "$hash_end" ]]; then
        hash_status="PASS"
    else
        hash_status="FAIL"
        errors=$((errors + 1))
    fi

    echo "[$hash_status] Evidence integrity"
}

# Generate a compact report
create_report() {
    local total_time=$((SECONDS - start_time))
    local generated_count

    generated_count=$(find "$OUTPUT" -type f | wc -l)

    {
        echo "FORENSIC ANALYSIS REPORT"
        echo "------------------------"
        echo "File: $(basename "$file_path")"
        echo "Type: $analysis_type"
        echo "Date: $(date)"
        echo "File format: $(file -b "$file_path" | cut -d, -f1)"

        echo
        echo "EXTRACTION"
        echo "Bulk Extractor: $bulk_status"
        echo "Bulk output files (nonempty): $bulk_count"
        echo "Strings: $strings_status"
        echo "Keyword matches: $keyword_count"
        echo "EXE mentions: $exe_count"
        echo "PCAP: $pcap_status"
        echo "Packets: $pcap_packets"
        echo "PCAP size: $pcap_size bytes"

        if [[ -n "${pcap_location:-}" ]]; then
            echo "PCAP location: $pcap_location"
        fi

        if [[ "$analysis_type" == "Disk" ]]; then
            echo
            echo "DISK ANALYSIS"
            echo "Binwalk: $binwalk_status"
            echo "Carving: $carving_status"
            echo "Carved files: $carved_count"
            echo "File list: disk/extracted_files.txt"
        else
            echo
            echo "MEMORY ANALYSIS"
            echo "Status: $memory_status"
            echo "Profile: $profile"
            echo "Processes: $process_count"
            echo "TCP connections: $connection_count"
            echo "Registry hives: $registry_count"
            echo "Detailed results: memory/"
        fi

        echo
        echo "EVIDENCE INTEGRITY"
        echo "SHA-256 Before: $hash_start"
        echo "SHA-256 After:  $hash_end"
        echo "Result: $hash_status"

        echo
        echo "SUMMARY"
        echo "Bulk time: ${bulk_time}s"
        echo "Strings time: ${strings_time}s"

        if [[ "$analysis_type" == "Disk" ]]; then
            echo "Disk time: ${disk_time}s"
        else
            echo "Memory time: ${memory_time}s"
        fi

        echo "Total runtime: ${total_time}s"
        echo "Generated files: $generated_count"
        echo "Errors: $errors"
        echo "Archive: analysis.zip"
    } > "$REPORT"
}

# Create a ZIP of the report and extracted results
create_archive() {
    if (
        cd "$OUTPUT" || exit 1

        zip -q -r analysis.zip . \
            -x './analysis.zip'
    ); then
        echo "[OK] ZIP created"
    else
        echo "[FAILED] ZIP creation"
        errors=$((errors + 1))

        echo "Archive creation failed." >> "$REPORT"
    fi
}

main() {
    check_root
    check_file
    select_type
    check_tools
    prepare_output

    hash_before
    bulk_analysis
    network_analysis
    strings_analysis

    if [[ "$analysis_type" == "Disk" ]]; then
        disk_analysis
    else
        memory_analysis
    fi

    hash_after
    create_report
    create_archive

    echo
    echo -e "${GREEN}Analysis completed.${NC}"
    echo "Report: $REPORT"
    echo "Errors: $errors"
}

main
