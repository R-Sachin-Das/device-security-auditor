import argparse
import sys
from audit_log import logger
from auditors import AndroidAuditor, WindowsAuditor, LinuxAuditor, IOSAuditor

def run_pipeline(platform: str, identifier: str):
    logger.info(f"Initializing master diagnostic stack for target platform: {platform.upper()}")
    
    platform_map = {
        "android": AndroidAuditor,
        "windows": WindowsAuditor,
        "linux": LinuxAuditor,
        "ios": IOSAuditor
    }
    
    if platform not in platform_map:
        logger.error(f"Execution terminated: Unsupported platform identifier flag presented.")
        return

    # Instantiate the selected auditor class
    auditor = platform_map[platform](device_id=identifier)
    
    # 1. Trigger Deep Security Scans
    security_report = auditor.scan_security()
    logger.info(f"==> [{platform.upper()} SECURITY REPORT RESULTS]:\n{json.dumps(security_report, indent=2)}")
    
    print("-" * 60)
    
    # 2. Trigger Deep Health Audits
    health_report = auditor.check_health()
    logger.info(f"==> [{platform.upper()} HEALTH REPORT RESULTS]:\n{json.dumps(health_report, indent=2)}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cross-Platform Security & Health Auditing Tool Suite")
    parser.add_argument("--platform", required=True, choices=["android", "windows", "linux", "ios"], help="Target system operational OS runtime")
    parser.add_argument("--id", required=True, help="Network IP address, interface location, or device hardware serial token identifier")
    
    args = parser.parse_args()
    
    # Global wrapper framework import dictionary check
    import json
    run_pipeline(args.platform, args.id)
