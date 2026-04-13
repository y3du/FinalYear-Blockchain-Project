import hashlib
import json
import math


def hash_data(data):
    
    if isinstance(data, dict):
        # Deterministic JSON serialization (sorted keys)
        data_str = json.dumps(data, sort_keys=True, default=str)
    elif isinstance(data, str):
        data_str = data
    else:
        data_str = str(data)

    return hashlib.sha256(data_str.encode('utf-8')).hexdigest()


def build_merkle_tree(records):
    
    if not records:
        return {
            'root': hash_data("empty"),
            'leaves': [],
            'tree': [],
            'record_count': 0
        }

    # Step 1: Hash each record to produce leaf nodes
    leaves = [hash_data(record) for record in records]

    # Build the tree level by level
    tree = [leaves[:]]  # First level is the leaves
    current_level = leaves[:]

    # Step 2: Combine pairs and hash up the tree
    while len(current_level) > 1:
        next_level = []

        # If odd number of nodes, duplicate the last one
        if len(current_level) % 2 != 0:
            current_level.append(current_level[-1])

        # Hash pairs together
        for i in range(0, len(current_level), 2):
            combined = current_level[i] + current_level[i + 1]
            parent_hash = hashlib.sha256(combined.encode('utf-8')).hexdigest()
            next_level.append(parent_hash)

        tree.append(next_level)
        current_level = next_level

    # The root is the single remaining hash
    merkle_root = current_level[0] if current_level else hash_data("empty")

    return {
        'root': merkle_root,
        'leaves': leaves,
        'tree': tree,
        'record_count': len(records)
    }


def generate_merkle_proof(record, records, tree_data=None):
    
    if tree_data is None:
        tree_data = build_merkle_tree(records)

    leaf_hash = hash_data(record)

    # Find the record's index in the leaves
    try:
        index = tree_data['leaves'].index(leaf_hash)
    except ValueError:
        return None  # Record not found in this batch

    proof = []
    current_index = index

    # Walk up the tree, collecting sibling hashes
    for level in tree_data['tree'][:-1]:  # Exclude the root level
        # Handle odd-length levels (last element duplicated)
        working_level = level[:]
        if len(working_level) % 2 != 0:
            working_level.append(working_level[-1])

        # Determine sibling
        if current_index % 2 == 0:
            # Current is left child, sibling is right
            sibling_index = current_index + 1
            if sibling_index < len(working_level):
                proof.append({
                    'hash': working_level[sibling_index],
                    'position': 'right'
                })
        else:
            # Current is right child, sibling is left
            sibling_index = current_index - 1
            proof.append({
                'hash': working_level[sibling_index],
                'position': 'left'
            })

        # Move to parent index
        current_index = current_index // 2

    return {
        'leaf_hash': leaf_hash,
        'proof': proof,
        'root': tree_data['root'],
        'record_index': index
    }


def verify_merkle_proof(record_or_hash, proof_data, expected_root):
    
    # Hash the record if it's not already a hash
    if isinstance(record_or_hash, dict):
        current_hash = hash_data(record_or_hash)
    else:
        current_hash = record_or_hash

    # Walk up the proof path
    for step in proof_data:
        sibling_hash = step['hash']
        if step['position'] == 'right':
            # Sibling is on the right: current + sibling
            combined = current_hash + sibling_hash
        else:
            # Sibling is on the left: sibling + current
            combined = sibling_hash + current_hash

        current_hash = hashlib.sha256(combined.encode('utf-8')).hexdigest()

    return current_hash == expected_root