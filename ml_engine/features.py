"""
NSL-KDD dataset feature definitions and mappings.
"""

NSL_KDD_COLUMNS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]

# Attack categories → binary label
ATTACK_MAP = {
    "normal": 0,
    # DoS
    "back":1,"land":1,"neptune":1,"pod":1,"smurf":1,"teardrop":1,
    "apache2":1,"udpstorm":1,"processtable":1,"mailbomb":1,
    # Probe
    "ipsweep":1,"nmap":1,"portsweep":1,"satan":1,"mscan":1,"saint":1,
    # R2L
    "ftp_write":1,"guess_passwd":1,"imap":1,"multihop":1,"phf":1,
    "spy":1,"warezclient":1,"warezmaster":1,"sendmail":1,"named":1,
    "snmpgetattack":1,"snmpguess":1,"worm":1,"xlock":1,"xsnoop":1,
    "httptunnel":1,
    # U2R
    "buffer_overflow":1,"loadmodule":1,"perl":1,"rootkit":1,
    "ps":1,"sqlattack":1,"xterm":1,
}

# Multi-class map
ATTACK_CATEGORY = {
    "normal":"Normal",
    "back":"DoS","land":"DoS","neptune":"DoS","pod":"DoS","smurf":"DoS",
    "teardrop":"DoS","apache2":"DoS","udpstorm":"DoS","processtable":"DoS","mailbomb":"DoS",
    "ipsweep":"Probe","nmap":"Probe","portsweep":"Probe","satan":"Probe","mscan":"Probe","saint":"Probe",
    "ftp_write":"R2L","guess_passwd":"R2L","imap":"R2L","multihop":"R2L","phf":"R2L",
    "spy":"R2L","warezclient":"R2L","warezmaster":"R2L","sendmail":"R2L","named":"R2L",
    "snmpgetattack":"R2L","snmpguess":"R2L","worm":"R2L","xlock":"R2L","xsnoop":"R2L","httptunnel":"R2L",
    "buffer_overflow":"U2R","loadmodule":"U2R","perl":"U2R","rootkit":"U2R",
    "ps":"U2R","sqlattack":"U2R","xterm":"U2R",
}

FLOW_FEATURES = [
    "duration","protocol_type","src_bytes","dst_bytes","flag",
    "count","srv_count","serror_rate","rerror_rate","same_srv_rate",
    "diff_srv_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate"
]
