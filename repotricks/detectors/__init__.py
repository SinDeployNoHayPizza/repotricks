"""Static detection rules for malicious git hooks and IDE tasks."""

from repotricks.detectors.base import DetectorBase
from repotricks.detectors.registry import DetectorRegistry
from repotricks.detectors.shell_injection import ShellInjectionDetector
from repotricks.detectors.reverse_shell import ReverseShellDetector
from repotricks.detectors.data_exfil import DataExfilDetector
from repotricks.detectors.credential_access import CredentialAccessDetector
from repotricks.detectors.obfuscation import ObfuscationDetector
from repotricks.detectors.vscode_tasks import VSCodeAutoExecDetector, VSCodeStealthDetector
from repotricks.detectors.git_config import GitConfigAbuseDetector
from repotricks.detectors.network_access import NetworkAccessDetector
from repotricks.detectors.filesystem_escape import FilesystemEscapeDetector
from repotricks.detectors.env_manipulation import EnvManipulationDetector
from repotricks.detectors.sudo_usage import SudoUsageDetector
from repotricks.detectors.hook_bypass import HookBypassDetector
from repotricks.detectors.excessive_hooks import ExcessiveHooksDetector
from repotricks.detectors.inventory import InventoryDetector

__all__ = [
    "DetectorBase",
    "DetectorRegistry",
    "ShellInjectionDetector",
    "ReverseShellDetector",
    "DataExfilDetector",
    "CredentialAccessDetector",
    "ObfuscationDetector",
    "VSCodeAutoExecDetector",
    "VSCodeStealthDetector",
    "GitConfigAbuseDetector",
    "NetworkAccessDetector",
    "FilesystemEscapeDetector",
    "EnvManipulationDetector",
    "SudoUsageDetector",
    "HookBypassDetector",
    "ExcessiveHooksDetector",
    "InventoryDetector",
]
