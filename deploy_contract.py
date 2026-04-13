import json
import os
from web3 import Web3
from solcx import compile_standard, install_solc


def deploy_contract():
    # Install solidity compiler
    install_solc('0.8.0')

    # Connect to Ganache
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545"))

    if not w3.is_connected():
        print("Failed to connect to Ganache. Make sure it's running on port 7545")
        return None, None

    print(f"Connected to Ganache. Chain ID: {w3.eth.chain_id}")

    # Read the Solidity file
    with open("contracts/HospitalData.sol", "r") as file:
        hospital_data_file = file.read()

    # Compile the contract
    compiled_sol = compile_standard(
        {
            "language": "Solidity",
            "sources": {"HospitalData.sol": {"content": hospital_data_file}},
            "settings": {
                "outputSelection": {
                    "*": {
                        "*": ["abi", "metadata", "evm.bytecode", "evm.bytecode.sourceMap"]
                    }
                }
            },
        },
        solc_version="0.8.0",
    )

    # Get bytecode and ABI
    bytecode = compiled_sol["contracts"]["HospitalData.sol"]["HospitalData"]["evm"]["bytecode"]["object"]
    abi = json.loads(compiled_sol["contracts"]["HospitalData.sol"]["HospitalData"]["metadata"])["output"]["abi"]

    # Verify that new functions exist in ABI
    function_names = [item['name'] for item in abi if item.get('type') == 'function']
    print(f"Contract functions: {function_names}")

    required_functions = ['anchorMerkleRoot', 'verifyMerkleRoot', 'getMerkleBatch', 'getMerkleBatchCount']
    for func in required_functions:
        if func in function_names:
            print(f"  ✓ {func} found in ABI")
        else:
            print(f"  ✗ {func} NOT found in ABI — check HospitalData.sol")

    # Get the first account from Ganache
    account = w3.eth.accounts[0]

    # Create the contract
    HospitalData = w3.eth.contract(abi=abi, bytecode=bytecode)

    # Get nonce
    nonce = w3.eth.get_transaction_count(account)

    # Build transaction
    transaction = HospitalData.constructor().build_transaction(
        {
            "chainId": w3.eth.chain_id,
            "gasPrice": w3.eth.gas_price,
            "from": account,
            "nonce": nonce,
        }
    )

    # Send transaction
    tx_hash = w3.eth.send_transaction(transaction)
    tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    contract_address = tx_receipt.contractAddress

    print(f"Contract deployed at: {contract_address}")

    # Save contract details
    contract_data = {
        "address": contract_address,
        "abi": abi
    }

    with open("contract_data.json", "w") as file:
        json.dump(contract_data, file, indent=4)

    print("Contract data saved to contract_data.json")

    # Test Merkle Root anchoring
    print("\n--- Testing Merkle Root anchoring ---")
    contract = w3.eth.contract(address=contract_address, abi=abi)

    test_root = bytes.fromhex("a" * 64)
    nonce = w3.eth.get_transaction_count(account)

    tx = contract.functions.anchorMerkleRoot(
        test_root, 5, "test"
    ).build_transaction({
        "chainId": w3.eth.chain_id,
        "gasPrice": w3.eth.gas_price,
        "from": account,
        "nonce": nonce,
    })

    tx_hash = w3.eth.send_transaction(tx)
    tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    print(f"Test Merkle Root anchored. TX: {tx_receipt.transactionHash.hex()}")

    # Verify
    batch_count = contract.functions.getMerkleBatchCount().call()
    print(f"Merkle batch count: {batch_count}")

    is_valid = contract.functions.verifyMerkleRoot(1, test_root).call()
    print(f"Merkle root verification: {is_valid}")

    print("\n--- Deployment complete! ---")
    print("IMPORTANT: You must redeploy the contract after updating HospitalData.sol")
    print("Run: python deploy_contract.py")

    return contract_address, abi


if __name__ == "__main__":
    deploy_contract()