#!/usr/bin/env python3
"""
Unified script to identify VMs discovered by both Dynatrace and vCenter,
and clean up their percentile blob utilization data.

This script:
1. Discovers targets (vCenter and Dynatrace) dynamically
2. Identifies VMs that have both vCenter and Dynatrace discovery
3. Retrieves their commodities from Dynatrace
4. Backs up percentile_blob data before modification
5. Locks write operations during update
6. Sets all utilization values to 0 for affected entity IDs

PREREQUISITES:
    1. Percentile_protobuf.py (RECOMMENDED) OR Percentile.proto file:
       - Option 1 (Recommended): Place Percentile_protobuf.py in the same directory as this script
         * No additional tools needed
         * Faster startup
       - Option 2: Provide Percentile.proto file via --proto-path
         * Requires protoc (Protocol Buffers compiler) to be installed
         * macOS: brew install protobuf
         * Linux: apt-get install protobuf-compiler
    
    2. Contact Turbonomic support to obtain Percentile_protobuf.py or Percentile.proto

Usage:
    # Using pre-generated Percentile_protobuf.py (recommended - no --proto-path needed)
    python3 cleanup_dynatrace_vcenter_percentile_blobs.py --host 9.*.*.* --username administrator --password ' '
    
    # Using Percentile.proto file (requires protoc)
    python3 cleanup_dynatrace_vcenter_percentile_blobs.py --host 9.*.*.* --username admin --password pass \
        --proto-path /path/to/Percentile.proto
    
    # Dry run (preview changes without updating)
    python3 cleanup_dynatrace_vcenter_percentile_blobs.py --host 9.*.*.* --username admin --password pass --dry-run
    
    # Specify custom database
    python3 cleanup_dynatrace_vcenter_percentile_blobs.py --host 9.*.*.* --username admin --password pass \
        --db-host localhost --db-user root --db-pass vmturbo
"""

import sys
import argparse
import subprocess
import os
import json
import time
from typing import List, Set, Dict, Optional, Tuple
from datetime import datetime

from google import protobuf

def check_and_install_package(module_name: str, package_name: str) -> bool:
    """Check if a package is installed, attempt to install if not"""
    try:
        __import__(module_name)
        return True
    except ImportError:
        print(f"[INFO] {package_name} library not found. Attempting to install...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", package_name])
            print(f"[SUCCESS] {package_name} installed successfully. Please restart the script.")
            sys.exit(0)
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Failed to install {package_name}: {e}")
            print(f"[ERROR] Please install manually with: pip3 install {package_name}")
            sys.exit(1)

check_and_install_package('mysql.connector', 'mysql-connector-python')
check_and_install_package('requests', 'requests')
check_and_install_package('urllib3', 'urllib3')
check_and_install_package('google.protobuf', 'protobuf')

import mysql.connector
from mysql.connector import Error
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VMEM_COMMODITY_TYPE = 53


class TurbonomicAPIClient:
    """Client for interacting with Turbonomic REST API"""
    
    def __init__(self, host: str, username: str = "", password: str = "",
                 session_cookie: str = "", oauth_token: str = "",
                 client_id: str = "", client_secret: str = "",
                 token_url: str = ""):
        self.base_url = f"https://{host}/api/v3"
        self.session = requests.Session()
        self.session.verify = False
        self.username = username
        self.password = password
        self.oauth_token = oauth_token
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_url = token_url
        self.token_expiry = None
        
        # Priority: OAuth token > Session cookie > Username/Password
        if oauth_token:
            self.session.headers.update({'Authorization': f'Bearer {oauth_token}'})
            print(f"[INFO] Using OAuth Bearer token for authentication")
        elif session_cookie:
            self.session.cookies.set('JSESSIONID', session_cookie)
            print(f"[INFO] Using session cookie for authentication")
        elif client_id and client_secret:
            print(f"[INFO] Using OAuth client credentials flow")
            self.authenticate_oauth()
        else:
            print(f"[INFO] Using username/password authentication")
            self.authenticate()
    
    def authenticate_oauth(self):
        """Authenticate using OAuth 2.0 client credentials flow"""
        if not self.token_url:
            # Default to standard OAuth endpoint if not provided
            self.token_url = f"{self.base_url}/oauth/token"
        
        try:
            print(f"[INFO] Requesting OAuth token from {self.token_url}")
            response = self.session.post(
                self.token_url,
                data={
                    'grant_type': 'client_credentials',
                    'client_id': self.client_id,
                    'client_secret': self.client_secret
                },
                headers={'Content-Type': 'application/x-www-form-urlencoded'}
            )
            response.raise_for_status()
            token_data = response.json()
            
            self.oauth_token = token_data.get('access_token')
            expires_in = token_data.get('expires_in', 3600)
            
            # Set token expiry time
            from datetime import datetime, timedelta
            self.token_expiry = datetime.now() + timedelta(seconds=expires_in)
            
            # Update session with bearer token
            self.session.headers.update({'Authorization': f'Bearer {self.oauth_token}'})
            print(f"[INFO] OAuth authentication successful. Token expires in {expires_in} seconds")
            
        except Exception as e:
            print(f"[ERROR] OAuth authentication failed: {str(e)}")
            raise
    
    def refresh_oauth_token(self):
        """Refresh OAuth token if expired or about to expire"""
        from datetime import datetime, timedelta
        
        if self.token_expiry and datetime.now() >= self.token_expiry - timedelta(minutes=5):
            print(f"[INFO] OAuth token expired or expiring soon, refreshing...")
            self.authenticate_oauth()
    
    def authenticate(self):
        """Authenticate using form-data POST (legacy username/password)"""
        login_url = f"{self.base_url}/login"
        try:
            response = self.session.post(
                login_url,
                data={'username': self.username, 'password': self.password},
                headers={'accept': 'application/json'}
            )
            response.raise_for_status()
            user_info = response.json()
            print(f"[INFO] Authenticated as {user_info.get('username', self.username)}")
        except Exception as e:
            print(f"[ERROR] Authentication failed: {e}")
            raise
    
    def test_connection(self) -> bool:
        """Test API connection"""
        try:
            response = self.session.get(f"{self.base_url}/users/me")
            response.raise_for_status()
            return True
        except Exception as e:
            print(f"[ERROR] Connection test failed: {e}")
            return False
    
    def get_targets(self) -> List[Dict]:
        """Get all targets"""
        try:
            response = self.session.get(f"{self.base_url}/targets")
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"[ERROR] Failed to get targets: {e}")
            return []
    
    def search_vms(self, page_size: int = 500) -> List[Dict]:
        """Search for VMs with pagination"""
        url = f"{self.base_url}/search"
        all_vms = []
        cursor = None
        page = 1
        
        print(f"[INFO] Fetching VMs (page size: {page_size})...")
        
        try:
            while True:
                params = {"types": "VirtualMachine", "limit": page_size}
                if cursor:
                    params["cursor"] = cursor
                
                if page % 10 == 0:
                    print(f"[INFO] Fetching page {page}...")
                
                response = self.session.get(url, params=params)
                response.raise_for_status()
                data = response.json()
                
                if isinstance(data, list):
                    all_vms.extend(data)
                    break
                elif isinstance(data, dict):
                    vms = data.get('entities', data.get('items', []))
                    all_vms.extend(vms)
                    
                    cursor = data.get('cursor')
                    if not cursor or len(vms) < page_size:
                        break
                    page += 1
                else:
                    break
            
            print(f"[INFO] Total VMs fetched: {len(all_vms)}")
            return all_vms
        except Exception as e:
            print(f"[ERROR] Failed to search VMs: {e}")
            return []
    
    def get_entity_details(self, entity_uuid: str) -> Optional[Dict]:
        """Get detailed entity information"""
        try:
            response = self.session.get(f"{self.base_url}/entities/{entity_uuid}")
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"[WARN] Failed to get entity details for {entity_uuid}: {e}")
            return None


class ProtobufHandler:
    """Handle protobuf encoding and decoding operations using generated Python code"""
    
    def __init__(self, proto_path: Optional[str] = None):
        self.proto_path = proto_path
        self.proto_dir = os.path.dirname(proto_path) if proto_path else '.'
        self.proto_module = None
        self._import_or_generate_proto()
    
    def _import_or_generate_proto(self):
        """Try to import pre-generated protobuf module, or generate it from .proto file"""
        try:
            script_dir = os.path.dirname(os.path.abspath(__file__))
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            
            print(f"[INFO] Attempting to import pre-generated Percentile_protobuf module...")
            import Percentile_protobuf
            self.proto_module = Percentile_protobuf
            print(f"[INFO] Successfully loaded pre-generated protobuf module")
            return
        except ImportError:
            print(f"[INFO] Pre-generated Percentile_protobuf.py not found, will generate from .proto file")
        
        # If pre-generated module not found, generate from .proto file
        if not self.proto_path:
            raise Exception(
                "Neither pre-generated Percentile_protobuf.py nor Percentile.proto file is available.\n"
                "Please provide either:\n"
                "  1. Percentile_protobuf.py (pre-generated Python protobuf file) in the same directory as this script, OR\n"
                "  2. Percentile.proto file via --proto-path parameter"
            )
        
        try:
            # Generate Python code from proto file
            output_dir = "/tmp/percentile_proto_gen"
            os.makedirs(output_dir, exist_ok=True)
            
            print(f"[INFO] Generating Python protobuf code from {self.proto_path}...")
            cmd = [
                'protoc',
                f'--python_out={output_dir}',
                self.proto_path,
                f'-I{self.proto_dir}'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                raise Exception(f"Failed to generate Python code: {result.stderr}")
            
            # Add output directory to Python path
            if output_dir not in sys.path:
                sys.path.insert(0, output_dir)
            
            # Import the generated module
            proto_filename = os.path.basename(self.proto_path).replace('.proto', '_protobuf')
            self.proto_module = __import__(proto_filename)
            
            print(f"[INFO] Successfully generated and loaded protobuf module")
        except Exception as e:
            print(f"[ERROR] Failed to generate/import protobuf code: {e}")
            raise
    
    def decode_blob(self, blob_data: bytes):
        """Decode protobuf blob to Python object"""
        try:
            percentile_counts = self.proto_module.PercentileCounts()
            percentile_counts.ParseFromString(blob_data)
            return percentile_counts
        except Exception as e:
            print(f"[ERROR] Failed to decode blob: {e}")
            return None
    
    def encode_to_protobuf(self, percentile_counts) -> Optional[bytes]:
        """Encode Python protobuf object to binary"""
        try:
            return percentile_counts.SerializeToString()
        except Exception as e:
            print(f"[ERROR] Failed to encode blob: {e}")
            return None


class PercentileDataParser:
    """Work with native protobuf objects instead of text parsing"""
    
    @staticmethod
    def contains_target_entities(percentile_counts, entity_oids: Set[int]) -> bool:
        """Check if protobuf object contains any target entity OIDs"""
        for record in percentile_counts.percentile_records:
            if record.entity_oid in entity_oids:
                return True
        return False


class DatabaseManager:
    """Manage database connections and operations"""
    
    def __init__(self, db_config: Dict):
        self.db_config = db_config
        self.lock_acquired = False
    
    def get_connection(self):
        """Create and return a database connection"""
        return mysql.connector.connect(**self.db_config, connection_timeout=30)
    
    def acquire_write_lock(self, connection) -> bool:
        """Acquire write lock on percentile_blobs table"""
        try:
            cursor = connection.cursor()
            print("[INFO] Acquiring write lock on percentile_blobs table...")
            cursor.execute("LOCK TABLES percentile_blobs WRITE")
            self.lock_acquired = True
            print("[INFO] Write lock acquired successfully")
            return True
        except Error as e:
            print(f"[ERROR] Failed to acquire write lock: {e}")
            return False
    
    def release_write_lock(self, connection):
        """Release write lock"""
        if self.lock_acquired:
            try:
                cursor = connection.cursor()
                cursor.execute("UNLOCK TABLES")
                self.lock_acquired = False
                print("[INFO] Write lock released")
            except Error as e:
                print(f"[WARN] Failed to release write lock: {e}")
    
    def fetch_all_blobs(self, connection):
        """
        Fetch all percentile blobs from database as an iterator.
        Returns an iterator to avoid loading all blobs into memory at once.
        """
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT start_timestamp, chunk_index, aggregation_window_length, data FROM percentile_blobs")
        # Use iterator to fetch rows one at a time
        for row in cursor:
            yield row
        cursor.close()
    
    def update_blob(self, connection, start_timestamp: int, chunk_index: int, new_blob_data: bytes):
        """Update a blob in the database"""
        cursor = connection.cursor()
        query = "UPDATE percentile_blobs SET data = %s WHERE start_timestamp = %s AND chunk_index = %s"
        cursor.execute(query, (new_blob_data, start_timestamp, chunk_index))
        connection.commit()
        cursor.close()


class PercentileBlobCleaner:
    """Handles percentile blob data cleanup operations"""
    
    def __init__(self, db_config: Dict, proto_path: str, detailed_log_file: Optional[str] = None):
        self.db_manager = DatabaseManager(db_config)
        self.proto_handler = ProtobufHandler(proto_path)
        self.parser = PercentileDataParser()
        self.target_oids = set()
        self.detailed_log_file = detailed_log_file
    
    def log_detailed(self, message: str):
        """Write detailed log message to file"""
        if self.detailed_log_file:
            with open(self.detailed_log_file, 'a') as f:
                f.write(f"{message}\n")
    
    def backup_percentile_blobs(self, entity_oids: Set[int], output_dir: str = '.') -> str:
        """Create backup of percentile_blobs data for specified entities"""
        if not entity_oids:
            print("[WARN] No entity OIDs to backup")
            return ""
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_file = os.path.join(output_dir, f"percentile_blobs_backup_{timestamp}.sql")
        
        print(f"\n[INFO] Creating backup of percentile_blobs data...")
        print(f"[INFO] Backup file: {backup_file}")
        
        try:
            connection = self.db_manager.get_connection()
            cursor = connection.cursor(dictionary=True)
            cursor.execute("SELECT start_timestamp, chunk_index, aggregation_window_length, data FROM percentile_blobs")
            
            print(f"[INFO] Processing blob records for backup...")
            
            with open(backup_file, 'w') as f:
                f.write(f"-- Percentile Blobs Backup\n")
                f.write(f"-- Generated: {datetime.now().isoformat()}\n")
                f.write(f"-- Target Entity OIDs: {len(entity_oids)}\n")
                f.write(f"-- OIDs: {', '.join(str(oid) for oid in entity_oids)}\n\n")
                
                backup_count = 0
                total_checked = 0
                # Iterate through records one at a time to avoid loading all into memory
                for record in cursor:
                    total_checked += 1
                    if total_checked % 100 == 0:
                        print(f"[PROGRESS] Checked {total_checked} blob records for backup...")
                    
                    percentile_counts = self.proto_handler.decode_blob(record['data'])
                    if percentile_counts and self.parser.contains_target_entities(percentile_counts, entity_oids):
                        f.write(f"-- Record: timestamp={record['start_timestamp']}, chunk={record['chunk_index']}\n")
                        f.write(f"-- Protobuf data (text format):\n")
                        # Convert protobuf object to text format for backup
                        from google.protobuf import text_format
                        proto_text = text_format.MessageToString(percentile_counts)
                        for line in proto_text.split('\n'):
                            f.write(f"-- {line}\n")
                        f.write("\n")
                        backup_count += 1
                
                f.write(f"\n-- Total records backed up: {backup_count} out of {total_checked} checked\n")
            
            cursor.close()
            connection.close()
            print(f"[INFO] Backup completed: {backup_count} relevant records backed up to {backup_file}")
            return backup_file
        except Error as e:
            print(f"[ERROR] Backup failed: {e}")
            return ""
    
    def update_records_to_zero(self, percentile_counts, blob_timestamp: int) -> Tuple[int, int]:
        """Update utilization values to 0 for target entities - ONLY for VMEM (commodity type 53)"""
        updated_count = 0
        total_count = len(percentile_counts.percentile_records)
        
        for record in percentile_counts.percentile_records:
            entity_oid = record.entity_oid
            commodity_type = record.commodity_type
            
            # ONLY update if entity is in target list AND commodity type is VMEM (53)
            if entity_oid in self.target_oids and commodity_type == VMEM_COMMODITY_TYPE:
                # Get original utilization values
                original_utilization = list(record.utilization)
                original_sum = sum(original_utilization)
                util_count = len(original_utilization)
                
                # Clear and set all utilization values to 0
                del record.utilization[:]
                record.utilization.extend([0] * util_count)
                
                updated_count += 1
                
                # Log detailed summary for this entity
                self.log_detailed(f"Timestamp: {blob_timestamp}")
                self.log_detailed("-" * 40)
                self.log_detailed(f"  Entity OID: {entity_oid}")
                self.log_detailed(f"  Commodity Type: {commodity_type}")
                self.log_detailed(f"  Total records in blob: {total_count}")
                self.log_detailed(f"  Original utilization sum: {original_sum}")
                self.log_detailed(f"  Updated utilization sum: 0")
                self.log_detailed("")
        
        return updated_count, total_count
    
    def process_blobs(self, entity_oids: Set[int], dry_run: bool = False, output_dir: str = '.') -> bool:
        """Main processing function to clean up percentile blobs"""
        if not entity_oids:
            print("[ERROR] No entity OIDs specified")
            return False
        
        self.target_oids = entity_oids
        
        print("\n" + "=" * 80)
        print("PERCENTILE BLOB CLEANUP PROCESS")
        print("=" * 80)
        print(f"Target Entity OIDs: {len(self.target_oids)}")
        print(f"Dry Run: {dry_run}")
        print("=" * 80)
        
        if not dry_run:
            backup_file = self.backup_percentile_blobs(entity_oids, output_dir)
            if not backup_file:
                print("[ERROR] Backup failed. Aborting update.")
                return False
        
        connection = None
        try:
            connection = self.db_manager.get_connection()
            print(f"[INFO] Database connection established")
            
            if not dry_run:
                if not self.db_manager.acquire_write_lock(connection):
                    print("[ERROR] Failed to acquire write lock. Aborting.")
                    return False
            
            blobs = self.db_manager.fetch_all_blobs(connection)
            print(f"\n[INFO] Processing blob records...")
            
            total_updated = 0
            processed_timestamps = set()
            skipped_blobs = 0
            total_blobs = 0
            
            for i, blob in enumerate(blobs, 1):
                total_blobs = i
                if i % 100 == 0:
                    print(f"[PROGRESS] Checked {i} blobs...")
                
                # Decode blob to protobuf object
                percentile_counts = self.proto_handler.decode_blob(blob['data'])
                if not percentile_counts or not self.parser.contains_target_entities(percentile_counts, entity_oids):
                    skipped_blobs += 1
                    continue
                
                processed_timestamps.add(blob['start_timestamp'])
                print(f"\n[INFO] Processing blob - timestamp: {blob['start_timestamp']}, chunk: {blob['chunk_index']}")
                print(f"[INFO] Found {len(percentile_counts.percentile_records)} records in blob")
                
                # Update records directly in the protobuf object
                updated_count, record_count = self.update_records_to_zero(percentile_counts, blob['start_timestamp'])
                total_updated += updated_count
                
                print(f"[INFO] Updated {updated_count} out of {record_count} records")
                
                if updated_count > 0 and not dry_run:
                    # Serialize the modified protobuf object back to binary
                    new_blob_data = self.proto_handler.encode_to_protobuf(percentile_counts)
                    if new_blob_data:
                        self.db_manager.update_blob(connection, blob['start_timestamp'],
                                                   blob['chunk_index'], new_blob_data)
                    else:
                        print(f"[ERROR] Failed to encode blob (timestamp: {blob['start_timestamp']})")
                elif updated_count > 0 and dry_run:
                    print(f"[DRY RUN] Would update blob (timestamp: {blob['start_timestamp']})")
            
            self._print_summary(total_blobs, len(processed_timestamps), skipped_blobs, total_updated, dry_run)
            
            return True
        except Error as e:
            print(f"[ERROR] Database operation failed: {e}")
            return False
        finally:
            if connection:
                if not dry_run:
                    self.db_manager.release_write_lock(connection)
                connection.close()
    
    def _print_summary(self, total_blobs: int, processed_count: int, skipped: int, 
                      updated: int, dry_run: bool):
        """Print processing summary"""
        print("\n" + "=" * 80)
        print("SUMMARY")
        print("=" * 80)
        print(f"Total blobs in database: {total_blobs}")
        print(f"Blobs containing target entities: {processed_count}")
        print(f"Blobs skipped (no target entities): {skipped}")
        print(f"Total records updated: {updated}")
        if dry_run:
            print("[DRY RUN] No changes were made to the database")
        else:
            print("[SUCCESS] Database updated successfully")
        print("=" * 80)
    


class DynatraceVCenterVMDiscovery:
    """Discovers VMs that are found by both Dynatrace and vCenter"""
    
    def __init__(self, api_client: TurbonomicAPIClient):
        self.api = api_client
        self.vcenter_target_uuid = None
        self.dynatrace_target_uuid = None
        self.dynatrace_vcenter_vms = []
    
    def find_targets(self) -> bool:
        """Find vCenter and Dynatrace targets dynamically"""
        print("\n[INFO] Discovering targets...")
        targets = self.api.get_targets()
        
        for target in targets:
            target_type = target.get('type', '')
            category = target.get('category', '')
            display_name = target.get('displayName', '')
            
            if category == 'Hypervisor' and 'vCenter' in target_type:
                self.vcenter_target_uuid = target.get('uuid')
                print(f"  [FOUND] vCenter: {display_name} ({self.vcenter_target_uuid})")
            
            if 'Dynatrace' in target_type or 'dynatrace' in display_name.lower():
                self.dynatrace_target_uuid = target.get('uuid')
                print(f"  [FOUND] Dynatrace: {display_name} ({self.dynatrace_target_uuid})")
        
        if not self.dynatrace_target_uuid:
            print("\n[ERROR] Dynatrace target not found!")
            print("[ERROR] This script requires a Dynatrace target to be configured.")
            return False
        
        if not self.vcenter_target_uuid:
            print("\n[WARN] vCenter target not found. Will search all VMs.")
        
        return True
    
    def discover_dynatrace_vcenter_vms(self, detailed_log_file: Optional[str] = None) -> List[Dict]:
        """
        Discover VMs that are found by both Dynatrace and vCenter.
        Returns list of VMs with their details including OIDs.
        """
        print("\n[INFO] Discovering VMs with both Dynatrace and vCenter discovery...")
        
        all_vms = self.api.search_vms()
        print(f"[INFO] Found {len(all_vms)} total VMs")
        
        if not all_vms:
            print("[WARN] No VMs found!")
            return []
        
        dynatrace_vcenter_vms = []
        
        print("\n[INFO] Analyzing VMs for Dynatrace + vCenter discovery...")
        for i, vm in enumerate(all_vms, 1):
            vm_uuid = vm.get('uuid', '')
            vm_name = vm.get('displayName', 'Unknown')
            
            if not vm_uuid:
                continue
            
            if i % 50 == 0:
                print(f"  [PROGRESS] Checked {i}/{len(all_vms)} VMs (found {len(dynatrace_vcenter_vms)} with both)...")
            
            vendor_ids = vm.get('vendorIds', {})
            has_dynatrace, has_vcenter, dynatrace_id, vcenter_id = self._check_vendor_ids(vendor_ids)
            
            if has_dynatrace and has_vcenter:
                details = self.api.get_entity_details(vm_uuid)
                oid = details.get('id') or details.get('oid') or vm_uuid if details else vm_uuid
                
                vm_info = {
                    'vm_uuid': vm_uuid,
                    'vm_name': vm_name,
                    'oid': oid,
                    'vcenter_vendor_id': vcenter_id,
                    'dynatrace_vendor_id': dynatrace_id,
                    'discovered_by': vm.get('discoveredBy', {}).get('displayName', 'Unknown'),
                    'all_vendor_ids': vendor_ids
                }
                
                dynatrace_vcenter_vms.append(vm_info)
                if detailed_log_file:
                    with open(detailed_log_file, 'a') as f:
                        f.write(f"[FOUND] VM: {vm_name} (OID: {oid})\n")
        
        print(f"\n[SUMMARY] Found {len(dynatrace_vcenter_vms)} VMs discovered by both Dynatrace and vCenter")
        self.dynatrace_vcenter_vms = dynatrace_vcenter_vms
        return dynatrace_vcenter_vms
    
    @staticmethod
    def _check_vendor_ids(vendor_ids: Dict) -> Tuple[bool, bool, Optional[str], Optional[str]]:
        """Check vendor IDs for Dynatrace and vCenter patterns"""
        has_dynatrace = False
        has_vcenter = False
        dynatrace_vendor_id = None
        vcenter_vendor_id = None
        
        for target_name, vendor_id in vendor_ids.items():
            if vendor_id:
                if vendor_id.startswith('VIRTUALMACHINE-'):
                    has_dynatrace = True
                    dynatrace_vendor_id = vendor_id
                elif vendor_id.startswith('vm-'):
                    has_vcenter = True
                    vcenter_vendor_id = vendor_id
        
        return has_dynatrace, has_vcenter, dynatrace_vendor_id, vcenter_vendor_id
    
    def save_results(self, output_file: str):
        """Save discovered VMs to JSON file"""
        try:
            with open(output_file, 'w') as f:
                json.dump(self.dynatrace_vcenter_vms, f, indent=2)
            print(f"[INFO] Results saved to: {output_file}")
        except Exception as e:
            print(f"[WARN] Failed to save results: {e}")


def validate_prerequisites(proto_path: Optional[str]) -> bool:
    """Validate that all prerequisites are met"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    protobuf_file = os.path.join(script_dir, 'Percentile_protobuf.py')
    
    if os.path.exists(protobuf_file):
        print(f"[INFO] Found pre-generated Percentile_protobuf.py - no .proto file needed")
        return True

    if not proto_path:
        print(f"[ERROR] Neither Percentile_protobuf.py nor Percentile.proto file is available")
        print("\n[SOLUTION] You need ONE of the following:")
        print("  Option 1 (Recommended): Place Percentile_protobuf.py in the same directory as this script")
        print("  Option 2: Provide Percentile.proto file via --proto-path parameter")
        print("\n  Contact Turbonomic support to obtain these files.")
        return False
    
    if not os.path.exists(proto_path):
        print(f"[ERROR] Percentile.proto file not found at: {proto_path}")
        print("\n[SOLUTION] Provide the correct path to Percentile.proto")
        print("  Or place Percentile_protobuf.py in the same directory as this script")
        return False
    
    # If using .proto file, check for protoc
    try:
        subprocess.run(['protoc', '--version'], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("[ERROR] protoc (Protocol Buffers compiler) not found")
        print("  This is required when using .proto files")
        print("  Install with: brew install protobuf (macOS) or apt-get install protobuf-compiler (Linux)")
        print("\n  Alternative: Use pre-generated Percentile_protobuf.py instead (no protoc needed)")
        return False
    
    return True


def main():
    parser = argparse.ArgumentParser(
        description='Unified script to clean up percentile blob data for VMs discovered by both Dynatrace and vCenter',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('--host', required=True, help='Turbonomic host (IP or hostname)')
    
    # Authentication options (mutually exclusive groups)
    auth_group = parser.add_argument_group('Authentication Options')
    auth_group.add_argument('--username', default='administrator', help='Turbonomic username (default: administrator)')
    auth_group.add_argument('--password', default='', help='Turbonomic password')
    auth_group.add_argument('--session-cookie', default='', help='Session cookie (JSESSIONID) for cookie-based auth')
    
    # OAuth/SSO options
    oauth_group = parser.add_argument_group('OAuth/SSO Options')
    oauth_group.add_argument('--oauth-token', default='', help='OAuth Bearer token for authentication')
    oauth_group.add_argument('--client-id', default='', help='OAuth client ID for client credentials flow')
    oauth_group.add_argument('--client-secret', default='', help='OAuth client secret for client credentials flow')
    oauth_group.add_argument('--token-url', default='', help='OAuth token endpoint URL (optional, defaults to /api/v3/oauth/token)')
    
    # Database options
    db_group = parser.add_argument_group('Database Options')
    db_group.add_argument('--db-host', default=None, help='Database host (default: same as --host)')
    db_group.add_argument('--db-port', type=int, default=3306, help='Database port (default: 3306)')
    db_group.add_argument('--db-user', default='root', help='Database user (default: root)')
    db_group.add_argument('--db-pass', default='vmturbo', help='Database password (default: vmturbo)')
    db_group.add_argument('--db-name', default='vmtdb', help='Database name (default: vmtdb)')
    
    parser.add_argument('--proto-path', required=False, default=None,
                       help='Path to Percentile.proto file (optional if Percentile_protobuf.py is in the same directory)')
    
    parser.add_argument('--dry-run', action='store_true', help='Preview changes without updating database')
    parser.add_argument('--output-dir', default='.', help='Directory for output files (default: current directory)')
    
    args = parser.parse_args()

    if not validate_prerequisites(args.proto_path):
        sys.exit(1)
    
    print(f"[INFO] Using proto file: {args.proto_path}")
    args.output_dir = os.path.abspath(args.output_dir)
    
    # Validate authentication options
    has_oauth = args.oauth_token or (args.client_id and args.client_secret)
    has_basic_auth = args.username and args.password
    has_cookie = args.session_cookie
    
    if not (has_oauth or has_basic_auth or has_cookie):
        # Prompt for password if no auth method provided
        if args.username and not args.password:
            import getpass
            args.password = getpass.getpass(f"Enter password for {args.username}@{args.host}: ")
        else:
            print("[ERROR] No authentication method provided. Use one of:")
            print("  - --oauth-token <token>")
            print("  - --client-id <id> --client-secret <secret>")
            print("  - --username <user> --password <pass>")
            print("  - --session-cookie <cookie>")
            sys.exit(1)
    
    if args.db_host is None:
        args.db_host = args.host
        print(f"[INFO] Database host not specified, using Turbonomic host: {args.db_host}")
    
    print("=" * 80)
    print("DYNATRACE + VCENTER VM PERCENTILE BLOB CLEANUP")
    print("=" * 80)
    print(f"\nTurbonomic Host: {args.host}")
    print(f"Database: {args.db_host}:{args.db_port}/{args.db_name}")
    print(f"Dry Run: {args.dry_run}")
    print("=" * 80)
    
    print("\n[INFO] Connecting to Turbonomic API...")
    api_client = TurbonomicAPIClient(
        host=args.host,
        username=args.username,
        password=args.password,
        session_cookie=args.session_cookie,
        oauth_token=args.oauth_token,
        client_id=args.client_id,
        client_secret=args.client_secret,
        token_url=args.token_url
    )
    
    if not api_client.test_connection():
        print("[ERROR] Failed to connect to Turbonomic API")
        sys.exit(1)
    
    print("[SUCCESS] Connected to Turbonomic API")
    
    discovery = DynatraceVCenterVMDiscovery(api_client)
    if not discovery.find_targets():
        sys.exit(1)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    detailed_log_file = os.path.join(args.output_dir, f"detailed_log_{timestamp}.txt")
    
    with open(detailed_log_file, 'w') as f:
        f.write("=" * 80 + "\n")
        f.write("DYNATRACE + VCENTER VM CLEANUP - DETAILED LOG\n")
        f.write("=" * 80 + "\n")
        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Turbonomic Host: {args.host}\n")
        f.write(f"Database: {args.db_host}:{args.db_port}/{args.db_name}\n")
        f.write("=" * 80 + "\n\n")
    
    print(f"[INFO] Detailed logging to: {detailed_log_file}")
    
    dynatrace_vcenter_vms = discovery.discover_dynatrace_vcenter_vms(detailed_log_file)
    
    if not dynatrace_vcenter_vms:
        print("\n[INFO] No VMs found with both Dynatrace and vCenter discovery")
        print("[INFO] Nothing to clean up. Exiting.")
        sys.exit(0)
    
    results_file = os.path.join(args.output_dir, f"dynatrace_vcenter_vms_{timestamp}.json")
    discovery.save_results(results_file)
    
    entity_oids = set()
    for vm in dynatrace_vcenter_vms:
        if vm['oid']:
            try:
                oid = int(vm['oid']) if isinstance(vm['oid'], str) and vm['oid'].isdigit() else vm['oid']
                entity_oids.add(oid)
            except (ValueError, TypeError):
                print(f"[WARN] Invalid OID for VM {vm['vm_name']}: {vm['oid']}")
    
    if not entity_oids:
        print("\n[ERROR] No valid OIDs found for cleanup")
        sys.exit(1)
    
    print(f"\n[INFO] Extracted {len(entity_oids)} entity OIDs for cleanup")
    
    db_config = {
        'host': args.db_host,
        'port': args.db_port,
        'user': args.db_user,
        'password': args.db_pass,
        'database': args.db_name
    }
    
    cleaner = PercentileBlobCleaner(db_config, args.proto_path, detailed_log_file)
    
    success = cleaner.process_blobs(entity_oids, args.dry_run, args.output_dir)
    
    if success:
        print("\n[SUCCESS] Cleanup completed successfully!")
        if not args.dry_run:
            print(f"[INFO] Backup and log files saved in: {args.output_dir}")
    else:
        print("\n[ERROR] Cleanup failed!")
        sys.exit(1)


if __name__ == "__main__":
    main()

