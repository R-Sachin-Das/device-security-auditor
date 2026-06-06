import subprocess
import json
from abc import ABC, abstractmethod
from audit_log import logger, handle_scan_exceptions

# Fallback dynamic import for optional windows scanning module
try:
    import winrm
except ImportError:
    winrm = None


class BaseAuditor(ABC):
    """Abstract Base Class enforcing structure across all auditing platforms."""
    def __init__(self, device_id: str):
        self.device_id = device_id

    @abstractmethod
    def scan_security(self) -> dict:
        pass

    @abstractmethod
    def check_health(self) -> dict:
        pass


class AndroidAuditor(BaseAuditor):
    """Advanced Android Auditor for deep security and vulnerability scanning."""
    
    @handle_scan_exceptions("Android Deep Security Scan")
    def scan_security(self) -> dict:
        results = {
            "root_or_compromised": False,
            "vulnerabilities_found": [],
            "spyware_and_threats_detected": [],
            "security_settings_status": {}
        }
        
        # 1. Root Binary Check
        check_su = subprocess.run(["adb", "-s", self.device_id, "shell", "which", "su"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if check_su.returncode == 0 or "su" in check_su.stdout:
            results["root_or_compromised"] = True
            results["vulnerabilities_found"].append("Device is rooted (su binary found).")

        # 2. SELinux Security Context Verification
        check_selinux = subprocess.run(["adb", "-s", self.device_id, "shell", "getenforce"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if "Permissive" in check_selinux.stdout or "Disabled" in check_selinux.stdout:
            results["root_or_compromised"] = True
            results["vulnerabilities_found"].append("SELinux kernel sandbox is disabled or permissive.")

        # 3. Settings Exploitation Check (Attack Surface Analysis)
        untrusted_apps = subprocess.run(["adb", "-s", self.device_id, "shell", "settings", "get", "secure", "install_non_market_apps"], stdout=subprocess.PIPE, text=True)
        adb_wifi = subprocess.run(["adb", "-s", self.device_id, "shell", "settings", "get", "global", "adb_wifi_enabled"], stdout=subprocess.PIPE, text=True)
        
        results["security_settings_status"]["allow_untrusted_sideloading"] = untrusted_apps.stdout.strip() == "1"
        results["security_settings_status"]["adb_over_wifi_exposed"] = adb_wifi.stdout.strip() == "1"

        if results["security_settings_status"]["allow_untrusted_sideloading"]:
            results["vulnerabilities_found"].append("Vulnerability: 'Install from Unknown Sources' is ENABLED.")
        if results["security_settings_status"]["adb_over_wifi_exposed"]:
            results["vulnerabilities_found"].append("Vulnerability: ADB network port configuration exposed over Wi-Fi.")

        # 4. Expanded Spyware / Malicious RAT Signature Database
        threat_database = {
            "com.mspy.android": "mSpy Stalkerware",
            "com.flexispy.sys": "FlexiSPY Surveillance Tool",
            "org.cydia.substrate": "Cydia Framework Engine",
            "com.chspace.wsa": "SpyBubble Monitor",
            "com.hoverwatch.user": "Hoverwatch Keylogger",
            "com.spyera.android": "Spyera Interceptor"
        }
        pkg_list = subprocess.run(["adb", "-s", self.device_id, "shell", "pm", "list", "packages"], stdout=subprocess.PIPE, text=True, check=True)
        for signature, threat_name in threat_database.items():
            if signature in pkg_list.stdout:
                results["spyware_and_threats_detected"].append(f"CRITICAL: {threat_name} ({signature}) detected.")

        return {"status": "success", "security_audit": results}

    @handle_scan_exceptions("Android Deep Health Audit")
    def check_health(self) -> dict:
        bat_res = subprocess.run(["adb", "-s", self.device_id, "shell", "dumpsys", "battery"], stdout=subprocess.PIPE, text=True, check=True)
        level, health = "Unknown", "Unknown"
        for line in bat_res.stdout.split('\n'):
            if "level:" in line: level = line.split(":")[-1].strip() + "%"
            if "health:" in line: health = "Good" if "2" in line else "Degraded"

        top_processes = subprocess.run(["adb", "-s", self.device_id, "shell", "top", "-b", "-n", "1", "-m", "5"], stdout=subprocess.PIPE, text=True, check=True)
        return {
            "status": "success",
            "parsed_health": {
                "battery_percentage": level,
                "hardware_health_state": health,
                "top_5_cpu_consuming_processes": [p.strip() for p in top_processes.stdout.strip().split('\n')[-5:] if p.strip()]
            }
        }


class WindowsAuditor(BaseAuditor):
    """Advanced Windows Auditor utilizing automated remote WinRM infrastructure diagnostics."""
    
    def __init__(self, device_id: str):
        super().__init__(device_id)
        # CONFIGURATION MANDATORY: Supply valid administrator tokens for the Windows endpoint
        self.username = "sachin"
        self.password = "2896"
        self.session = None
        if winrm:
            self.session = winrm.Session(f"http://{self.device_id}:5985/wsman", auth=(self.username, self.password), transport='ntlm')

    @handle_scan_exceptions("Windows Deep Security Scan")
    def scan_security(self) -> dict:
        if not self.session:
            return {"status": "failed", "error": "pywinrm library missing. Install via pip."}
            
        results = {"antivirus_compromised": False, "firewall_vulnerabilities": [], "suspicious_startup_persistence": []}
        
        # Antivirus Status Verification
        av_run = self.session.run_ps("Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusEnabled | ConvertTo-Json")
        if av_run.status_code == 0:
            data = json.loads(av_run.std_out.decode('utf-8'))
            if not data.get("RealTimeProtectionEnabled") or not data.get("AntivirusEnabled"):
                results["antivirus_compromised"] = True

        # Firewall Integrity Assessment
        fw_run = self.session.run_ps("Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json")
        if fw_run.status_code == 0:
            profiles = json.loads(fw_run.std_out.decode('utf-8'))
            if not isinstance(profiles, list): profiles = [profiles]
            for p in profiles:
                if not p.get("Enabled"):
                    results["firewall_vulnerabilities"].append(f"Firewall profile [{p.get('Name')}] is completely DISABLED.")

        # Registry Run Key Malware Persistence Scan
        reg_run = self.session.run_ps("Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' | Get-Member -MemberType NoteProperty | Select-Object -ExpandProperty Name | ConvertTo-Json")
        if reg_run.status_code == 0 and reg_run.std_out.strip():
            try:
                items = json.loads(reg_run.std_out.decode('utf-8'))
                results["suspicious_startup_persistence"] = items if isinstance(items, list) else [items]
            except json.JSONDecodeError:
                pass

        return {"status": "success", "deep_security_audit": results}

    @handle_scan_exceptions("Windows Deep Health Audit")
    def check_health(self) -> dict:
        if not self.session: return {"status": "failed", "error": "pywinrm execution engine context uninitialized."}
        ps_script = """
        $os = Get-CimInstance Win32_OperatingSystem
        $cs = Get-CimInstance Win32_ComputerSystem
        @{
            UptimeDays = ((Get-Date) - $os.LastBootUpTime).Days
            TotalMemoryGB = [Math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
            FreeMemoryGB = [Math]::Round($os.FreePhysicalMemory / 1MB, 2)
        } | ConvertTo-Json
        """
        run_cmd = self.session.run_ps(ps_script)
        if run_cmd.status_code == 0:
            return {"status": "success", "deep_parsed_health": json.loads(run_cmd.std_out.decode('utf-8'))}
        return {"status": "failed", "error": "Unable to extract remote Windows system infrastructure metrics."}


class LinuxAuditor(BaseAuditor):
    """Local or remote Linux infrastructure Auditor."""
    
    @handle_scan_exceptions("Linux Security Scan")
    def scan_security(self) -> dict:
        results = {"untrusted_listening_ports": [], "rootkit_indicators_found": False}
        
        # Check for unexpected listening ports exposed to the network
        net_check = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, text=True)
        for line in net_check.stdout.split('\n'):
            if "LISTEN" in line and ("0.0.0.0" in line or "*" in line):
                results["untrusted_listening_ports"].append(line.strip())
                
        return {"status": "success", "security_audit": results}

    @handle_scan_exceptions("Linux Health Audit")
    def check_health(self) -> dict:
        # Pull CPU usage and memory stats natively
        mem_check = subprocess.run(["free", "-h"], stdout=subprocess.PIPE, text=True)
        load_check = subprocess.run(["uptime"], stdout=subprocess.PIPE, text=True)
        return {
            "status": "success",
            "memory_utilization": mem_check.stdout.strip(),
            "load_average": load_check.stdout.strip()
        }


class IOSAuditor(BaseAuditor):
    """iOS Mobile Auditor leveraging underlying libimobiledevice wrappers on Kali Linux."""
    
    @handle_scan_exceptions("iOS Security Scan")
    def scan_security(self) -> dict:
        # iOS security audits rely on pairing checks and deployment logs
        check_pairing = subprocess.run(["idevicepair", "list"], stdout=subprocess.PIPE, text=True)
        paired_count = len([line for line in check_pairing.stdout.split('\n') if line.strip()])
        return {
            "status": "success",
            "security_audit": {
                "trusted_host_pairings_detected": paired_count,
                "sandbox_compromise_noted": "Requires full filesystem dump via MVT verification framework mechanisms."
            }
        }

    @handle_scan_exceptions("iOS Health Audit")
    def check_health(self) -> dict:
        # Pull basic hardware configuration profiles over the lightning bus connection
        info_check = subprocess.run(["ideviceinfo", "-k", "BatteryCurrentCapacity"], stdout=subprocess.PIPE, text=True)
        capacity = info_check.stdout.strip() if info_check.returncode == 0 else "Unknown"
        return {
            "status": "success",
            "parsed_health": {
                "ios_device_connected_id": self.device_id,
                "battery_capacity_percentage": capacity if capacity else "100% (or AC balanced)"
            }
        }
