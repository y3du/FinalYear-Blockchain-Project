import json
import os
import time
import hashlib
import threading
from web3 import Web3
from datetime import datetime
from merkle_tree import build_merkle_tree, generate_merkle_proof, verify_merkle_proof, hash_data
from encryption import (
    encrypt_value, decrypt_value,
    encrypt_record_fields, decrypt_record_fields,
    SENSITIVE_FIELDS
)


BATCH_SIZE_THRESHOLD = 10      # Commit when this many records accumulate
BATCH_TIME_THRESHOLD = 3600    # Commit after this many seconds (1 hour)
BATCH_STORAGE_FILE = "merkle_batch_store.json"


class BatchManager:

    def __init__(self):
        self.pending_batch = []
        self.batch_start_time = time.time()
        self.batches_store_file = BATCH_STORAGE_FILE
        self.batches = self._load_batches()
        self._lock = threading.Lock()

    def _load_batches(self):
        try:
            if os.path.exists(self.batches_store_file):
                with open(self.batches_store_file, 'r') as f:
                    return json.load(f)
        except (json.JSONDecodeError, Exception) as e:
            print(f"Warning: Could not load batch store: {e}")
        return []

    def _save_batches(self):
        try:
            with open(self.batches_store_file, 'w') as f:
                json.dump(self.batches, f, indent=2)
        except Exception as e:
            print(f"Error saving batch store: {e}")

    def add_to_batch(self, record):
        with self._lock:
            record['pending_id'] = f"PENDING_{len(self.pending_batch)}_{int(time.time())}"
            record['added_to_batch_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            self.pending_batch.append(record)

            pending_id = record['pending_id']
            print(f"Record added to pending batch. Batch size: {len(self.pending_batch)}/{BATCH_SIZE_THRESHOLD}")
            return pending_id

    def is_batch_ready(self):
        if len(self.pending_batch) == 0:
            return False

        if len(self.pending_batch) >= BATCH_SIZE_THRESHOLD:
            return True

        elapsed = time.time() - self.batch_start_time
        if elapsed >= BATCH_TIME_THRESHOLD and len(self.pending_batch) > 0:
            return True

        return False

    def build_and_commit_batch(self, blockchain_manager):
        with self._lock:
            if not self.pending_batch:
                return None

            records_to_commit = self.pending_batch[:]
            self.pending_batch = []
            self.batch_start_time = time.time()

        record_types = set(r.get('record_type_category', 'mixed') for r in records_to_commit)
        batch_type = record_types.pop() if len(record_types) == 1 else 'mixed'

        tree_data = build_merkle_tree(records_to_commit)
        merkle_root = tree_data['root']

        success, result = blockchain_manager.anchor_merkle_root_to_ethereum(
            merkle_root=merkle_root,
            record_count=len(records_to_commit),
            batch_type=batch_type
        )

        if not success:
            # Put records back in pending batch on failure
            with self._lock:
                self.pending_batch = records_to_commit + self.pending_batch
            print(f"Failed to anchor Merkle root: {result}")
            return None

        batch_record = {
            'batch_id': len(self.batches) + 1,
            'merkle_root': merkle_root,
            'record_count': len(records_to_commit),
            'batch_type': batch_type,
            'records': records_to_commit,
            'tree_data': {
                'root': tree_data['root'],
                'leaves': tree_data['leaves'],
                'tree': tree_data['tree']
            },
            'ethereum_tx': result,
            'committed_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }

        self.batches.append(batch_record)
        self._save_batches()

        print(f"Batch #{batch_record['batch_id']} committed: {len(records_to_commit)} records, "
              f"Merkle root: {merkle_root[:16]}..., TX: {result[:20]}...")

        return batch_record

    def force_commit(self, blockchain_manager):
        if self.pending_batch:
            return self.build_and_commit_batch(blockchain_manager)
        return None

    def get_pending_count(self):
        return len(self.pending_batch)

    def get_pending_records(self):
        return self.pending_batch[:]

    def get_committed_batches(self):
        return self.batches

    def get_batch_by_id(self, batch_id):
        for batch in self.batches:
            if batch['batch_id'] == batch_id:
                return batch
        return None

    def get_all_batched_records(self, record_type_category=None):
        all_records = []
        for batch in self.batches:
            for record in batch.get('records', []):
                if record_type_category is None or record.get('record_type_category') == record_type_category:
                    # Add batch context
                    record_copy = record.copy()
                    record_copy['batch_id'] = batch['batch_id']
                    record_copy['merkle_root'] = batch['merkle_root']
                    record_copy['source'] = 'batched'
                    all_records.append(record_copy)
        return all_records

    def generate_proof_for_record(self, batch_id, record_index):

        batch = self.get_batch_by_id(batch_id)
        if not batch:
            return None

        records = batch.get('records', [])
        if record_index < 0 or record_index >= len(records):
            return None

        tree_data = batch.get('tree_data')
        if not tree_data:
            # Rebuild tree if not stored
            tree_data = build_merkle_tree(records)

        record = records[record_index]
        proof = generate_merkle_proof(record, records, tree_data)

        if proof:
            proof['batch_id'] = batch_id
            proof['merkle_root_on_chain'] = batch['merkle_root']

        return proof

    def verify_record_in_batch(self, record, batch_id):
        
        batch = self.get_batch_by_id(batch_id)
        if not batch:
            return False, {'error': 'Batch not found'}

        tree_data = batch.get('tree_data')
        if not tree_data:
            tree_data = build_merkle_tree(batch.get('records', []))

        proof = generate_merkle_proof(record, batch.get('records', []), tree_data)
        if not proof:
            return False, {'error': 'Record not found in batch'}

        is_valid = verify_merkle_proof(
            record,
            proof['proof'],
            batch['merkle_root']
        )

        return is_valid, {
            'batch_id': batch_id,
            'merkle_root': batch['merkle_root'],
            'record_index': proof['record_index'],
            'leaf_hash': proof['leaf_hash'],
            'proof_length': len(proof['proof']),
            'is_valid': is_valid
        }


class BlockchainManager:
    def __init__(self, ganache_url="http://127.0.0.1:7545"):
        self.w3 = Web3(Web3.HTTPProvider(ganache_url))
        self.contract = None
        self.contract_address = None
        self.batch_manager = BatchManager()
        self.load_contract()

    def load_contract(self):
        try:
            with open("contract_data.json", "r") as file:
                contract_data = json.load(file)
                self.contract_address = contract_data["address"]
                abi = contract_data["abi"]
                self.contract = self.w3.eth.contract(
                    address=self.contract_address,
                    abi=abi
                )
                print(f"Contract loaded at: {self.contract_address}")
        except FileNotFoundError:
            print("Contract data not found. Please deploy the contract first.")
            self.contract = None

    def is_connected(self):
        return self.w3.is_connected() and self.contract is not None

    def get_account(self, index=0):
        return self.w3.eth.accounts[index]

    # ============== ENCRYPTION HELPERS ==============

    def _encrypt_sensitive_fields(self, record_type, **fields):
        """Encrypt sensitive fields before blockchain storage"""
        return encrypt_record_fields(record_type, fields)

    def _decrypt_sensitive_fields(self, record_type, fields_dict):
        """Decrypt sensitive fields after reading from blockchain"""
        return decrypt_record_fields(record_type, fields_dict)

    # ============== MERKLE ROOT ANCHORING ==============

    def anchor_merkle_root_to_ethereum(self, merkle_root, record_count, batch_type, account_index=0):
        """
        Anchor a Merkle Root to the Ethereum smart contract.
        This is the ONLY Ethereum transaction needed for an entire batch of records.
        
        Args:
            merkle_root: The Merkle Root hash string (64 hex chars)
            record_count: Number of records in the batch
            batch_type: Type of records ('medical_report', 'test_result', etc.)
            
        Returns:
            tuple: (success: bool, tx_hash_or_error: str)
        """
        if not self.is_connected():
            return False, "Not connected to blockchain"

        try:
            account = self.get_account(account_index)
            nonce = self.w3.eth.get_transaction_count(account)

            # Convert hex string to bytes32
            merkle_root_bytes = bytes.fromhex(merkle_root)

            tx = self.contract.functions.anchorMerkleRoot(
                merkle_root_bytes,
                record_count,
                batch_type
            ).build_transaction({
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
                "from": account,
                "nonce": nonce,
            })

            tx_hash = self.w3.eth.send_transaction(tx)
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

            return True, tx_receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    def _check_and_commit_batch(self):
        """Check if batch is ready and commit if so"""
        if self.batch_manager.is_batch_ready():
            result = self.batch_manager.build_and_commit_batch(self)
            if result:
                print(f"Auto-committed batch #{result['batch_id']}")

    def force_commit_batch(self):
        """Force commit the current pending batch (called manually or by scheduler)"""
        return self.batch_manager.force_commit(self)

    # ============== RECORD ADDITION (with batching + encryption) ==============

    def add_medical_report(self, patient_id, patient_name, report_type,
                           report_data, diagnosis, severity, doctor_name, account_index=0):
        """
        Add medical report — encrypts sensitive fields, adds to batch queue,
        and ALSO writes individually to Ethereum for backward compatibility.
        """
        if not self.is_connected():
            return False, "Not connected to blockchain"

        try:
            # Encrypt sensitive fields for on-chain storage
            encrypted = self._encrypt_sensitive_fields(
                'medical_report',
                report_data=report_data,
                diagnosis=diagnosis
            )

            account = self.get_account(account_index)
            nonce = self.w3.eth.get_transaction_count(account)

            # Write encrypted data to Ethereum (individual record — backward compat)
            tx = self.contract.functions.addMedicalReport(
                patient_id, patient_name, report_type,
                encrypted.get('report_data', report_data),
                encrypted.get('diagnosis', diagnosis),
                severity, doctor_name
            ).build_transaction({
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
                "from": account,
                "nonce": nonce,
            })

            tx_hash = self.w3.eth.send_transaction(tx)
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

            # Also add to pending batch for Merkle batching
            batch_record = {
                'record_type_category': 'medical_report',
                'patient_id': patient_id,
                'patient_name': patient_name,
                'report_type': report_type,
                'report_data': encrypted.get('report_data', report_data),
                'diagnosis': encrypted.get('diagnosis', diagnosis),
                'severity': severity,
                'doctor_name': doctor_name,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'individual_tx': tx_receipt.transactionHash.hex()
            }
            self.batch_manager.add_to_batch(batch_record)

            # Check if batch should be committed
            self._check_and_commit_batch()

            return True, tx_receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    def add_test_result(self, patient_id, patient_name, test_name,
                        test_result, normal_range, severity, remarks, account_index=0):
        """Add test result with encryption and batching"""
        if not self.is_connected():
            return False, "Not connected to blockchain"

        try:
            # Encrypt sensitive fields
            encrypted = self._encrypt_sensitive_fields(
                'test_result',
                test_result=test_result,
                remarks=remarks
            )

            account = self.get_account(account_index)
            nonce = self.w3.eth.get_transaction_count(account)

            tx = self.contract.functions.addTestResult(
                patient_id, patient_name, test_name,
                encrypted.get('test_result', test_result),
                normal_range, severity,
                encrypted.get('remarks', remarks)
            ).build_transaction({
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
                "from": account,
                "nonce": nonce,
            })

            tx_hash = self.w3.eth.send_transaction(tx)
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

            # Add to pending batch
            batch_record = {
                'record_type_category': 'test_result',
                'patient_id': patient_id,
                'patient_name': patient_name,
                'test_name': test_name,
                'test_result': encrypted.get('test_result', test_result),
                'normal_range': normal_range,
                'severity': severity,
                'remarks': encrypted.get('remarks', remarks),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'individual_tx': tx_receipt.transactionHash.hex()
            }
            self.batch_manager.add_to_batch(batch_record)
            self._check_and_commit_batch()

            return True, tx_receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    def add_multiple_test_results(self, patient_id, patient_name, tests, account_index=0):
        """Add multiple test results at once"""
        if not self.is_connected():
            return False, "Not connected to blockchain"

        results = []
        for test in tests:
            success, result = self.add_test_result(
                patient_id,
                patient_name,
                test['test_name'],
                test['test_result'],
                test['normal_range'],
                test['severity'],
                test.get('remarks', ''),
                account_index
            )
            results.append({
                'test_name': test['test_name'],
                'success': success,
                'result': result
            })

        all_success = all(r['success'] for r in results)
        return all_success, results

    def add_vaccination_record(self, patient_id, patient_name, vaccine_name,
                               batch_number, dose_number, next_due_date, account_index=0):
        """Add vaccination record (no sensitive fields to encrypt, but still batched)"""
        if not self.is_connected():
            return False, "Not connected to blockchain"

        try:
            account = self.get_account(account_index)
            nonce = self.w3.eth.get_transaction_count(account)

            tx = self.contract.functions.addVaccinationRecord(
                patient_id, patient_name, vaccine_name,
                batch_number, dose_number, next_due_date
            ).build_transaction({
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
                "from": account,
                "nonce": nonce,
            })

            tx_hash = self.w3.eth.send_transaction(tx)
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

            # Add to pending batch
            batch_record = {
                'record_type_category': 'vaccination',
                'patient_id': patient_id,
                'patient_name': patient_name,
                'vaccine_name': vaccine_name,
                'batch_number': batch_number,
                'dose_number': dose_number,
                'next_due_date': next_due_date,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'individual_tx': tx_receipt.transactionHash.hex()
            }
            self.batch_manager.add_to_batch(batch_record)
            self._check_and_commit_batch()

            return True, tx_receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    def add_general_record(self, patient_id, patient_name, record_type,
                           record_data, account_index=0):
        """Add general record with encryption and batching"""
        if not self.is_connected():
            return False, "Not connected to blockchain"

        try:
            # Encrypt sensitive fields
            encrypted = self._encrypt_sensitive_fields(
                'general',
                record_data=record_data
            )

            account = self.get_account(account_index)
            nonce = self.w3.eth.get_transaction_count(account)

            tx = self.contract.functions.addGeneralRecord(
                patient_id, patient_name, record_type,
                encrypted.get('record_data', record_data)
            ).build_transaction({
                "chainId": self.w3.eth.chain_id,
                "gasPrice": self.w3.eth.gas_price,
                "from": account,
                "nonce": nonce,
            })

            tx_hash = self.w3.eth.send_transaction(tx)
            tx_receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

            # Add to pending batch
            batch_record = {
                'record_type_category': 'general',
                'patient_id': patient_id,
                'patient_name': patient_name,
                'record_type': record_type,
                'record_data': encrypted.get('record_data', record_data),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'individual_tx': tx_receipt.transactionHash.hex()
            }
            self.batch_manager.add_to_batch(batch_record)
            self._check_and_commit_batch()

            return True, tx_receipt.transactionHash.hex()
        except Exception as e:
            return False, str(e)

    # ============== RECORD RETRIEVAL (with decryption) ==============

    def get_all_medical_reports(self):
        """Get all medical reports from Ethereum, decrypting sensitive fields"""
        if not self.is_connected():
            return []

        reports = []
        try:
            count = self.contract.functions.getMedicalReportsCount().call()
            for i in range(count):
                report = self.contract.functions.getMedicalReport(i).call()
                record = {
                    "id": report[0],
                    "patient_id": report[1],
                    "patient_name": report[2],
                    "report_type": report[3],
                    "report_data": report[4],
                    "diagnosis": report[5],
                    "severity": report[6],
                    "doctor_name": report[7],
                    "timestamp": datetime.fromtimestamp(report[8]).strftime('%Y-%m-%d %H:%M:%S'),
                    "added_by": report[9]
                }
                # Decrypt sensitive fields
                record = self._decrypt_sensitive_fields('medical_report', record)
                reports.append(record)
        except Exception as e:
            print(f"Error fetching reports: {e}")

        return reports

    def get_all_test_results(self):
        """Get all test results from Ethereum, decrypting sensitive fields"""
        if not self.is_connected():
            return []

        tests = []
        try:
            count = self.contract.functions.getTestResultsCount().call()
            for i in range(count):
                test = self.contract.functions.getTestResult(i).call()
                record = {
                    "id": test[0],
                    "patient_id": test[1],
                    "patient_name": test[2],
                    "test_name": test[3],
                    "test_result": test[4],
                    "normal_range": test[5],
                    "severity": test[6],
                    "remarks": test[7],
                    "timestamp": datetime.fromtimestamp(test[8]).strftime('%Y-%m-%d %H:%M:%S'),
                    "added_by": test[9]
                }
                # Decrypt sensitive fields
                record = self._decrypt_sensitive_fields('test_result', record)
                tests.append(record)
        except Exception as e:
            print(f"Error fetching tests: {e}")

        return tests

    def get_all_vaccination_records(self):
        """Get all vaccination records (no decryption needed — no sensitive fields)"""
        if not self.is_connected():
            return []

        vaccinations = []
        try:
            count = self.contract.functions.getVaccinationRecordsCount().call()
            for i in range(count):
                vacc = self.contract.functions.getVaccinationRecord(i).call()
                vaccinations.append({
                    "id": vacc[0],
                    "patient_id": vacc[1],
                    "patient_name": vacc[2],
                    "vaccine_name": vacc[3],
                    "batch_number": vacc[4],
                    "dose_number": vacc[5],
                    "next_due_date": vacc[6],
                    "timestamp": datetime.fromtimestamp(vacc[7]).strftime('%Y-%m-%d %H:%M:%S'),
                    "added_by": vacc[8]
                })
        except Exception as e:
            print(f"Error fetching vaccinations: {e}")

        return vaccinations

    def get_all_general_records(self):
        """Get all general records, decrypting sensitive fields"""
        if not self.is_connected():
            return []

        records = []
        try:
            count = self.contract.functions.getGeneralRecordsCount().call()
            for i in range(count):
                record = self.contract.functions.getGeneralRecord(i).call()
                rec = {
                    "id": record[0],
                    "patient_id": record[1],
                    "patient_name": record[2],
                    "record_type": record[3],
                    "record_data": record[4],
                    "timestamp": datetime.fromtimestamp(record[5]).strftime('%Y-%m-%d %H:%M:%S'),
                    "added_by": record[6]
                }
                # Decrypt sensitive fields
                rec = self._decrypt_sensitive_fields('general', rec)
                records.append(rec)
        except Exception as e:
            print(f"Error fetching records: {e}")

        return records

    # ============== MERKLE BATCH RETRIEVAL & VERIFICATION ==============

    def get_merkle_batches_from_ethereum(self):
        """Get all Merkle batches stored on Ethereum"""
        if not self.is_connected():
            return []

        batches = []
        try:
            count = self.contract.functions.getMerkleBatchCount().call()
            for i in range(count):
                batch = self.contract.functions.getMerkleBatch(i).call()
                batches.append({
                    "batch_id": batch[0],
                    "merkle_root": batch[1].hex(),
                    "record_count": batch[2],
                    "batch_type": batch[3],
                    "timestamp": datetime.fromtimestamp(batch[4]).strftime('%Y-%m-%d %H:%M:%S'),
                    "submitted_by": batch[5]
                })
        except Exception as e:
            print(f"Error fetching Merkle batches: {e}")

        return batches

    def verify_record_on_chain(self, record, batch_id):
        """
        Verify a record against its on-chain Merkle root.
        
        1. Generates Merkle proof from off-chain storage
        2. Retrieves Merkle root from Ethereum
        3. Verifies the proof
        
        Args:
            record: The record data to verify
            batch_id: The batch ID
            
        Returns:
            tuple: (is_valid, details)
        """
        # Step 1: Get proof from off-chain storage
        is_valid_offchain, offchain_details = self.batch_manager.verify_record_in_batch(record, batch_id)

        if not is_valid_offchain:
            return False, offchain_details

        # Step 2: Verify Merkle root matches what's on Ethereum
        if self.is_connected():
            try:
                merkle_root_hex = offchain_details['merkle_root']
                merkle_root_bytes = bytes.fromhex(merkle_root_hex)

                on_chain_valid = self.contract.functions.verifyMerkleRoot(
                    batch_id,
                    merkle_root_bytes
                ).call()

                offchain_details['on_chain_verified'] = on_chain_valid
                offchain_details['fully_verified'] = is_valid_offchain and on_chain_valid

                return on_chain_valid, offchain_details
            except Exception as e:
                offchain_details['on_chain_error'] = str(e)
                offchain_details['on_chain_verified'] = False
                return False, offchain_details
        else:
            offchain_details['on_chain_verified'] = False
            offchain_details['on_chain_error'] = 'Not connected to Ethereum'
            return is_valid_offchain, offchain_details

    def generate_merkle_proof_for_record(self, batch_id, record_index):
        """Generate a Merkle proof for a specific record"""
        return self.batch_manager.generate_proof_for_record(batch_id, record_index)

    # ============== STATS ==============

    def get_stats(self):
        if not self.is_connected():
            return {
                "reports": 0, "tests": 0, "vaccinations": 0, "general": 0,
                "merkle_batches": 0, "pending_batch": 0
            }

        try:
            stats = {
                "reports": self.contract.functions.getMedicalReportsCount().call(),
                "tests": self.contract.functions.getTestResultsCount().call(),
                "vaccinations": self.contract.functions.getVaccinationRecordsCount().call(),
                "general": self.contract.functions.getGeneralRecordsCount().call(),
            }

            # Add Merkle batch stats
            try:
                stats["merkle_batches"] = self.contract.functions.getMerkleBatchCount().call()
            except:
                stats["merkle_batches"] = len(self.batch_manager.get_committed_batches())

            stats["pending_batch"] = self.batch_manager.get_pending_count()

            return stats
        except:
            return {
                "reports": 0, "tests": 0, "vaccinations": 0, "general": 0,
                "merkle_batches": 0, "pending_batch": 0
            }

    def get_batch_stats(self):
        """Get detailed batch statistics"""
        committed = self.batch_manager.get_committed_batches()
        total_batched_records = sum(b.get('record_count', 0) for b in committed)

        return {
            'total_committed_batches': len(committed),
            'total_batched_records': total_batched_records,
            'pending_records': self.batch_manager.get_pending_count(),
            'batch_size_threshold': BATCH_SIZE_THRESHOLD,
            'batch_time_threshold_seconds': BATCH_TIME_THRESHOLD,
            'ethereum_transactions_saved': max(0, total_batched_records - len(committed))
        }


blockchain = BlockchainManager()