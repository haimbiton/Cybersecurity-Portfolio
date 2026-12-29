#!/bin/bash

# ==========================================
# Project: Vulner - Penetration Testing
# Program: ZX301
# Student Name: Haim Biton
# Student ID: S6
# Class Code: TMagen773647
# Lecturer: Eliran Berkovich
# ==========================================


# Verify that the script is running with root privileges
root_check() {
    if [[ ! $(id -u) == "0"  ]]; 
        then
            echo "the tool must run as root"
            exit 1 
    fi        

}

# Creativity: Verify that all required tools are installed before execution
tools_check(){

    for tool in nmap hydra searchsploit zip figlet
    do
        if ! command -v $tool &> /dev/null; then
            echo "$tool is not installed"
            exit 1
        else
            echo "$tool is installed"
        fi
    done
}

# Display a welcome banner using Figlet
hi(){
    figlet "hi"


}

# Create timestamped directories for logs and reports
REPORTING(){
    read -p "please enter output directory name: " dir
    ts=$(date +"%H:%M")
    mkdir -p "./$dir"/{logs_$ts,reports_$ts} 2> /dev/null
    echo "The tool will save output logs and reports at $(pwd)/$dir"
    or="$(pwd)/$dir/reports_$ts"
    ol="$(pwd)/$dir/logs_$ts"


}

# Validate the network address format and request user confirmation
valid_IP(){
    read -p "please enter your target network ip address [ip/netmask-10.0.0.0/24]: " un
    ip="$(echo $un | cut -d "/" -f 1)"
    netmask="$(echo $un | cut -d "/" -f 2)"
    
    
    if [[ ! $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]];
        then
        echo "Invalid IP address"
        echo "try again"
        sleep 2
        valid_IP
    fi

    if [[ ! $netmask -lt 32 ]];
            then
                echo "your netmask is invalid"
                echo "try again"
                sleep 2
                valid_IP
            else
                echo "the tool start at $ts" >> "$or/report.txt"
                echo "your target ip address to scan is $ip in the network nask $netmask" | tee -a "$or/report.txt"
    fi
    read -p "please approve the network address to scan [y/n/exit]" ua

    if [[ $ua == "y" ]];
        then
            echo "yes.."
    elif [[ $ua == "n" ]];
        then
            echo "start again and input new network ip address and netmask"
            sleep 2
            valid_IP
    elif [[ $ua == "exit" ]];
        then
            echo "the tool will exit in 2 seconds"
            for x in {1..3};do
                echo "$x..."
                sleep 1
            done
            exit 1
    fi

}

# Handle the selected scan mode and generate network reports
scanning(){
    read -p "the tool have 2 scannig options basic or full
    [basic] will scan your network to find TCP and UDP open ports and service version detaction
    [full] will scan like basic and add vulnerabilities detected on live hosts
    please choose your scanning option:" user_scan
    echo "the user choose scanning mode $user_scan" | tee -a "$or/report.txt"

    case $user_scan in
        "basic")
                echo "the tool will start a basic scan"
                nmap -sV -sS -sU -p 21,22,23,3389 --exclude "$ip" --open "$un" -oN "$ol/nmap_scan.txt" &> /dev/null
                echo "the hosts found up in the network" | tee -a "$ol/nmap_scan.txt"
                #grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" "$ol/nmap_scan.txt" | tee -a "$ol/nmap_scan.txt"
                echo " the targets with open ports " >> "$or/report.txt"
        ;;
        "full")
                echo " the tool will start a full scan"
                nmap -sV -sS -sU -p 21,22,23,3389 --exclude "$ip" --script=vuln --open "$un" -oX "$ol/nmap_scan.xml" -oN "$ol/nmap_scan.txt" &> /dev/null
        ;;
        *)
                echo "no input or valid scan"
                scanning
            ;;
    esac
    
    awk '/Nmap scan report for/ {ip=$5} /Host is up/ {print "\n[+] Host: " ip} /^[0-9]+\/(tcp|udp)[[:space:]]+open[[:space:]]/ {print "  - Port: " $1 " (" $3 ")"}' $ol/nmap_scan.txt | tee -a "$or/hosts.txt"
    awk '/Nmap scan report for/ {ip=$5} /Host is up/ {print "\n[+] Host: " ip} /^[0-9]+\/(tcp|udp)[[:space:]]+open[[:space:]]/ {print "  - Port: " $1 " (" $3 ")"}' $ol/nmap_scan.txt >> "$or/report.txt"

}

# Allow the user to select a default or custom password list
password_list(){
    read -p "use deafult password list?
    [y/n]: " choice

    case $choice in
        y)
            passlist="password.lst"
        ;;
        n)
            read -p  "enter password list path: " passlist
        ;;
        *)
            echo "invalid choice"
            password_list
        ;;
    esac

    if [[ -f $passlist && -r $passlist ]]; then
        echo "password list is ready"
    else
        echo "invalid password list"
        password_list
    fi



}

# Generate a report of detected login services
login_services(){
    awk '/Nmap scan report for/ {ip=$5}
    $2 == "open" && $1 ~ /^(21|22|23|3389)\/tcp$/ {
        print ip, $1, $3
    }' "$ol/nmap_scan.txt" | tee "$or/login_services.txt"
}


# Perform the authorized lab credential audit
weak_credentials(){

   userlist="users.lst"

    if [[ ! -f $userlist || ! -r $userlist ]]; then
    echo "Invalid username list"
    return 1
    fi

    echo "Starting weak credentials audit" | tee -a "$or/report.txt"

    touch "$or/weak_credentials.txt"

    while read -r target port service
    do
        port_number=$(echo $port | cut -d "/" -f 1)
        echo "Checking $service on $target:$port_number" | tee -a "$or/weak_credentials.txt"
        case $service in
        
            ftp)
                echo "FTP detected on $target"
               timeout 60s hydra -L $userlist -P $passlist $target ftp 2> /dev/null | tee -a "$or/weak_credentials.txt"
            ;;
            ssh)
                echo "SSH detected on $target"
                timeout 60s hydra -L $userlist  -P $passlist $target ssh 2> /dev/null | tee -a "$or/weak_credentials.txt"
            ;;
            telnet)
                echo "TELNET detected on $target"
                timeout 60s hydra -L $userlist  -P $passlist $target telnet 2> /dev/null | tee -a "$or/weak_credentials.txt"
            ;;
            ms-wbt-server)
                echo "RDP detected on $target"
                timeout 60s hydra -L $userlist  -P $passlist $target rdp 2> /dev/null | tee -a "$or/weak_credentials.txt"
            ;;
        esac

    done < "$or/login_services.txt"
}

# Generate a vulnerability report in Full mode only
vulnerability_mapping(){

    if [[ $user_scan == "full" ]]; then
        echo "Starting vulnerability mapping"
       searchsploit --nmap "$ol/nmap_scan.xml" > "$or/searchsploit.txt" 2> "$ol/searchsploit_errors.txt" &&
        echo "Searchsploit scan completed"
    fi

}

# Display the collected scan results and report locations
final_report(){

    echo "Scan completed"
    echo "========== FINAL REPORT =========="
    cat "$or/report.txt"

    echo "========== LOGIN SERVICES =========="
    cat "$or/login_services.txt"

    echo "========== WEAK CREDENTIALS =========="
    cat "$or/weak_credentials.txt"

    if [[ $user_scan == "full" ]]; then
        echo "Vulnerability results saved at:"
        echo "$or/searchsploit.txt"
    fi

}

# Allow the user to search for keywords in the generated reports
search_results(){

    read -p "Enter a keyword to search in the results: " keyword

    if [[ -z "$keyword" ]]; then
        echo "No keyword entered"
    else
        grep -riF -- "$keyword" "$or" || echo "No matching results found"
    fi


}

# Compress the logs and reports into a ZIP archive
save_zip(){

    read -p "Save results as ZIP? [y/n]: " save

    if [[ $save == "y" ]]; then
        zip -r "${dir}_${ts}.zip" "$ol" "$or"
        echo "Results saved as ZIP"
    fi

}



# ==========================================
# Main program execution
# ==========================================

root_check
tools_check
hi
REPORTING
valid_IP
scanning
password_list
login_services
weak_credentials
vulnerability_mapping
final_report
search_results
save_zip