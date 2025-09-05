import subprocess
import logging
import json
import os
from datetime import datetime
import requests

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AutomatedPatchingSystem:
    def __init__(self, config_file='patching_config.json'):
        self.config_file = config_file
        self.patch_history = []
        self.load_config()

    def load_config(self):
        """Load patching configuration"""
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = {
                'auto_patch': True,
                'patch_sources': {
                    'ubuntu': 'https://api.launchpad.net/1.0/ubuntu/+archive/primary',
                    'centos': 'https://api.centos.org/v1/updates',
                    'windows': 'https://api.microsoft.com/v1/updates'
                },
                'risk_threshold': 0.8,
                'test_patches': True,
                'rollback_enabled': True
            }
            self.save_config()

    def save_config(self):
        """Save patching configuration"""
        with open(self.config_file, 'w') as f:
            json.dump(self.config, f, indent=4)

    def assess_vulnerability(self, vulnerability_data):
        """Assess vulnerability and determine patching priority"""
        severity = vulnerability_data.get('vulnerability_score', 0)
        vuln_type = vulnerability_data.get('vulnerability_type', 'unknown')

        # Determine patching priority based on severity and type
        if severity >= 0.9:
            priority = 'critical'
        elif severity >= 0.7:
            priority = 'high'
        elif severity >= 0.5:
            priority = 'medium'
        else:
            priority = 'low'

        return {
            'priority': priority,
            'should_patch': severity >= self.config['risk_threshold'],
            'estimated_downtime': self._estimate_downtime(vuln_type, priority)
        }

    def _estimate_downtime(self, vuln_type, priority):
        """Estimate downtime for patching"""
        base_downtime = {
            'critical': 300,  # 5 minutes
            'high': 600,      # 10 minutes
            'medium': 1800,   # 30 minutes
            'low': 3600       # 1 hour
        }

        # Adjust based on vulnerability type
        if vuln_type in ['kernel', 'system']:
            return base_downtime[priority] * 2
        elif vuln_type in ['application', 'service']:
            return base_downtime[priority] * 1.5
        else:
            return base_downtime[priority]

    def find_available_patches(self, vulnerability_data):
        """Find available patches for the vulnerability"""
        vuln_id = vulnerability_data.get('cve_id', '')
        affected_system = vulnerability_data.get('affected_system', 'unknown')

        patches = []

        # Simulate patch lookup (in real implementation, query patch databases)
        if vuln_id:
            patches.append({
                'patch_id': f"PATCH-{vuln_id}",
                'description': f"Security patch for {vuln_id}",
                'url': f"https://patches.example.com/{vuln_id}",
                'compatibility': self._check_compatibility(affected_system)
            })

        return patches

    def _check_compatibility(self, system):
        """Check patch compatibility with system"""
        # Simplified compatibility check
        compatible_systems = ['ubuntu', 'centos', 'windows', 'linux', 'macos']
        return system.lower() in compatible_systems

    def apply_patch(self, patch_info, vulnerability_data):
        """Apply a security patch"""
        if not self.config['auto_patch']:
            logger.info("Auto-patching disabled")
            return {'status': 'skipped', 'reason': 'auto_patch_disabled'}

        patch_id = patch_info.get('patch_id', 'unknown')
        logger.info(f"Applying patch: {patch_id}")

        try:
            # Pre-patch backup
            backup_result = self._create_backup(vulnerability_data)
            if not backup_result['success']:
                return {'status': 'failed', 'reason': 'backup_failed'}

            # Test patch if enabled
            if self.config['test_patches']:
                test_result = self._test_patch(patch_info)
                if not test_result['success']:
                    return {'status': 'failed', 'reason': 'test_failed'}

            # Apply patch
            apply_result = self._execute_patch_application(patch_info)

            if apply_result['success']:
                # Post-patch verification
                verify_result = self._verify_patch(patch_info, vulnerability_data)

                # Log successful patch
                self._log_patch_application(patch_info, vulnerability_data, 'success')

                return {
                    'status': 'success',
                    'patch_id': patch_id,
                    'applied_at': datetime.now().isoformat()
                }
            else:
                # Attempt rollback
                if self.config['rollback_enabled']:
                    self._rollback_patch(patch_info, backup_result)

                return {'status': 'failed', 'reason': 'application_failed'}

        except Exception as e:
            logger.error(f"Error applying patch {patch_id}: {e}")
            return {'status': 'error', 'reason': str(e)}

    def _create_backup(self, vulnerability_data):
        """Create system backup before patching"""
        try:
            # Simulate backup creation
            backup_cmd = "echo 'Creating system backup...'"
            result = subprocess.run(backup_cmd, shell=True, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("Backup created successfully")
                return {'success': True, 'backup_path': '/tmp/backup.tar.gz'}
            else:
                logger.error("Backup creation failed")
                return {'success': False, 'error': result.stderr}

        except Exception as e:
            logger.error(f"Backup error: {e}")
            return {'success': False, 'error': str(e)}

    def _test_patch(self, patch_info):
        """Test patch in isolated environment"""
        try:
            # Simulate patch testing
            test_cmd = "echo 'Testing patch...'"
            result = subprocess.run(test_cmd, shell=True, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("Patch test passed")
                return {'success': True}
            else:
                logger.error("Patch test failed")
                return {'success': False, 'error': result.stderr}

        except Exception as e:
            logger.error(f"Test error: {e}")
            return {'success': False, 'error': str(e)}

    def _execute_patch_application(self, patch_info):
        """Execute the actual patch application"""
        try:
            # Simulate patch application based on system type
            patch_url = patch_info.get('url', '')

            if 'ubuntu' in patch_url or 'apt' in patch_url:
                cmd = "echo 'sudo apt update && sudo apt install -y security-patches'"
            elif 'centos' in patch_url or 'yum' in patch_url:
                cmd = "echo 'sudo yum update -y --security'"
            elif 'windows' in patch_url:
                cmd = "echo 'Installing Windows security updates...'"
            else:
                cmd = "echo 'Applying generic security patch...'"

            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("Patch applied successfully")
                return {'success': True}
            else:
                logger.error("Patch application failed")
                return {'success': False, 'error': result.stderr}

        except Exception as e:
            logger.error(f"Application error: {e}")
            return {'success': False, 'error': str(e)}

    def _verify_patch(self, patch_info, vulnerability_data):
        """Verify that the patch resolved the vulnerability"""
        try:
            # Simulate vulnerability verification
            verify_cmd = "echo 'Verifying patch effectiveness...'"
            result = subprocess.run(verify_cmd, shell=True, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("Patch verification successful")
                return {'success': True}
            else:
                logger.warning("Patch verification inconclusive")
                return {'success': False, 'error': result.stderr}

        except Exception as e:
            logger.error(f"Verification error: {e}")
            return {'success': False, 'error': str(e)}

    def _rollback_patch(self, patch_info, backup_info):
        """Rollback a failed patch"""
        try:
            logger.info("Rolling back patch...")

            # Simulate rollback
            rollback_cmd = "echo 'Rolling back to previous state...'"
            result = subprocess.run(rollback_cmd, shell=True, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("Rollback successful")
                return {'success': True}
            else:
                logger.error("Rollback failed")
                return {'success': False, 'error': result.stderr}

        except Exception as e:
            logger.error(f"Rollback error: {e}")
            return {'success': False, 'error': str(e)}

    def _log_patch_application(self, patch_info, vulnerability_data, status):
        """Log patch application details"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'patch_id': patch_info.get('patch_id'),
            'vulnerability': vulnerability_data.get('cve_id'),
            'status': status,
            'system': vulnerability_data.get('affected_system')
        }

        self.patch_history.append(log_entry)
        logger.info(f"Patch logged: {log_entry}")

    def get_patch_history(self):
        """Get patching history"""
        return self.patch_history

    def schedule_patching(self, vulnerability_data, delay_minutes=0):
        """Schedule patching for later execution"""
        # In a real implementation, this would use a task scheduler
        logger.info(f"Scheduling patch for {vulnerability_data.get('cve_id')} in {delay_minutes} minutes")
        return {'scheduled': True, 'delay': delay_minutes}

if __name__ == "__main__":
    # Example usage
    patching_system = AutomatedPatchingSystem()

    vulnerability = {
        'cve_id': 'CVE-2023-12345',
        'vulnerability_score': 0.85,
        'vulnerability_type': 'application',
        'affected_system': 'ubuntu'
    }

    assessment = patching_system.assess_vulnerability(vulnerability)
    print("Vulnerability assessment:", assessment)

    if assessment['should_patch']:
        patches = patching_system.find_available_patches(vulnerability)
        if patches:
            result = patching_system.apply_patch(patches[0], vulnerability)
            print("Patch result:", result)