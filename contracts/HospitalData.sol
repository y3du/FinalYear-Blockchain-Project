pragma solidity ^0.8.0;

contract HospitalData {
    
    
    struct MedicalReport {
        uint256 id;
        string patientId;
        string patientName;
        string reportType;
        string reportData;
        string diagnosis;
        string severity;
        string doctorName;
        uint256 timestamp;
        address addedBy;
    }
    
    struct TestResult {
        uint256 id;
        string patientId;
        string patientName;
        string testName;
        string testResult;
        string normalRange;
        string severity;
        string remarks;
        uint256 timestamp;
        address addedBy;
    }
    
    struct VaccinationRecord {
        uint256 id;
        string patientId;
        string patientName;
        string vaccineName;
        string batchNumber;
        string doseNumber;
        string nextDueDate;
        uint256 timestamp;
        address addedBy;
    }
    
    struct GeneralRecord {
        uint256 id;
        string patientId;
        string patientName;
        string recordType;
        string recordData;
        uint256 timestamp;
        address addedBy;
    }
    
    // ============== NEW: Merkle Root Batch Structure ==============
    
    struct MerkleBatch {
        uint256 batchId;
        bytes32 merkleRoot;
        uint256 recordCount;
        string batchType;       // "medical_report", "test_result", "vaccination", "general", "mixed"
        uint256 timestamp;
        address submittedBy;
    }
    
    // ============== STORAGE ==============
    
    MedicalReport[] public medicalReports;
    TestResult[] public testResults;
    VaccinationRecord[] public vaccinationRecords;
    GeneralRecord[] public generalRecords;
    MerkleBatch[] public merkleBatches;
    
    uint256 public reportCount = 0;
    uint256 public testCount = 0;
    uint256 public vaccinationCount = 0;
    uint256 public generalCount = 0;
    uint256 public batchCount = 0;
    
    // Mapping from batch ID to Merkle root for quick lookup
    mapping(uint256 => bytes32) public batchMerkleRoots;
    
    address public owner;
    
    // ============== EVENTS ==============
    
    event ReportAdded(uint256 indexed id, string patientId, string severity, address addedBy);
    event TestAdded(uint256 indexed id, string patientId, string severity, address addedBy);
    event VaccinationAdded(uint256 indexed id, string patientId, address addedBy);
    event GeneralRecordAdded(uint256 indexed id, string patientId, address addedBy);
    event MerkleRootAnchored(uint256 indexed batchId, bytes32 merkleRoot, uint256 recordCount, string batchType, address submittedBy);
    
    constructor() {
        owner = msg.sender;
    }
    
    // ============== EXISTING FUNCTIONS (kept for backward compatibility) ==============
    
    function addMedicalReport(
        string memory _patientId,
        string memory _patientName,
        string memory _reportType,
        string memory _reportData,
        string memory _diagnosis,
        string memory _severity,
        string memory _doctorName
    ) public {
        reportCount++;
        medicalReports.push(MedicalReport(
            reportCount,
            _patientId,
            _patientName,
            _reportType,
            _reportData,
            _diagnosis,
            _severity,
            _doctorName,
            block.timestamp,
            msg.sender
        ));
        emit ReportAdded(reportCount, _patientId, _severity, msg.sender);
    }
    
    function addTestResult(
        string memory _patientId,
        string memory _patientName,
        string memory _testName,
        string memory _testResult,
        string memory _normalRange,
        string memory _severity,
        string memory _remarks
    ) public {
        testCount++;
        testResults.push(TestResult(
            testCount,
            _patientId,
            _patientName,
            _testName,
            _testResult,
            _normalRange,
            _severity,
            _remarks,
            block.timestamp,
            msg.sender
        ));
        emit TestAdded(testCount, _patientId, _severity, msg.sender);
    }
    
    function addVaccinationRecord(
        string memory _patientId,
        string memory _patientName,
        string memory _vaccineName,
        string memory _batchNumber,
        string memory _doseNumber,
        string memory _nextDueDate
    ) public {
        vaccinationCount++;
        vaccinationRecords.push(VaccinationRecord(
            vaccinationCount,
            _patientId,
            _patientName,
            _vaccineName,
            _batchNumber,
            _doseNumber,
            _nextDueDate,
            block.timestamp,
            msg.sender
        ));
        emit VaccinationAdded(vaccinationCount, _patientId, msg.sender);
    }
    
    function addGeneralRecord(
        string memory _patientId,
        string memory _patientName,
        string memory _recordType,
        string memory _recordData
    ) public {
        generalCount++;
        generalRecords.push(GeneralRecord(
            generalCount,
            _patientId,
            _patientName,
            _recordType,
            _recordData,
            block.timestamp,
            msg.sender
        ));
        emit GeneralRecordAdded(generalCount, _patientId, msg.sender);
    }
    
    // ============== NEW: Merkle Root Anchoring ==============
    
    /**
     * @dev Anchor a Merkle Root for a batch of records.
     *      Instead of writing individual records, write ONE hash that
     *      cryptographically commits to ALL records in the batch.
     * @param _merkleRoot The Merkle Root hash (32 bytes)
     * @param _recordCount Number of records in this batch
     * @param _batchType Type of records in the batch
     */
    function anchorMerkleRoot(
        bytes32 _merkleRoot,
        uint256 _recordCount,
        string memory _batchType
    ) public {
        batchCount++;
        
        merkleBatches.push(MerkleBatch(
            batchCount,
            _merkleRoot,
            _recordCount,
            _batchType,
            block.timestamp,
            msg.sender
        ));
        
        batchMerkleRoots[batchCount] = _merkleRoot;
        
        emit MerkleRootAnchored(batchCount, _merkleRoot, _recordCount, _batchType, msg.sender);
    }
    
    /**
     * @dev Verify that a given Merkle Root matches what's stored for a batch
     * @param _batchId The batch ID to check
     * @param _merkleRoot The Merkle Root to verify
     * @return bool Whether the roots match
     */
    function verifyMerkleRoot(uint256 _batchId, bytes32 _merkleRoot) public view returns (bool) {
        require(_batchId > 0 && _batchId <= batchCount, "Invalid batch ID");
        return batchMerkleRoots[_batchId] == _merkleRoot;
    }
    
    /**
     * @dev Get a Merkle batch by index
     */
    function getMerkleBatch(uint256 _index) public view returns (
        uint256, bytes32, uint256, string memory, uint256, address
    ) {
        require(_index < merkleBatches.length, "Index out of bounds");
        MerkleBatch memory batch = merkleBatches[_index];
        return (
            batch.batchId,
            batch.merkleRoot,
            batch.recordCount,
            batch.batchType,
            batch.timestamp,
            batch.submittedBy
        );
    }
    
    /**
     * @dev Get total number of Merkle batches
     */
    function getMerkleBatchCount() public view returns (uint256) {
        return merkleBatches.length;
    }
    
    // ============== EXISTING GETTER FUNCTIONS ==============
    
    function getMedicalReport(uint256 _index) public view returns (
        uint256, string memory, string memory, string memory, 
        string memory, string memory, string memory, string memory, uint256, address
    ) {
        require(_index < medicalReports.length, "Index out of bounds");
        MedicalReport memory report = medicalReports[_index];
        return (
            report.id,
            report.patientId,
            report.patientName,
            report.reportType,
            report.reportData,
            report.diagnosis,
            report.severity,
            report.doctorName,
            report.timestamp,
            report.addedBy
        );
    }
    
    function getTestResult(uint256 _index) public view returns (
        uint256, string memory, string memory, string memory,
        string memory, string memory, string memory, string memory, uint256, address
    ) {
        require(_index < testResults.length, "Index out of bounds");
        TestResult memory test = testResults[_index];
        return (
            test.id,
            test.patientId,
            test.patientName,
            test.testName,
            test.testResult,
            test.normalRange,
            test.severity,
            test.remarks,
            test.timestamp,
            test.addedBy
        );
    }
    
    function getVaccinationRecord(uint256 _index) public view returns (
        uint256, string memory, string memory, string memory,
        string memory, string memory, string memory, uint256, address
    ) {
        require(_index < vaccinationRecords.length, "Index out of bounds");
        VaccinationRecord memory vacc = vaccinationRecords[_index];
        return (
            vacc.id,
            vacc.patientId,
            vacc.patientName,
            vacc.vaccineName,
            vacc.batchNumber,
            vacc.doseNumber,
            vacc.nextDueDate,
            vacc.timestamp,
            vacc.addedBy
        );
    }
    
    function getGeneralRecord(uint256 _index) public view returns (
        uint256, string memory, string memory, string memory,
        string memory, uint256, address
    ) {
        require(_index < generalRecords.length, "Index out of bounds");
        GeneralRecord memory record = generalRecords[_index];
        return (
            record.id,
            record.patientId,
            record.patientName,
            record.recordType,
            record.recordData,
            record.timestamp,
            record.addedBy
        );
    }
    
    function getMedicalReportsCount() public view returns (uint256) {
        return medicalReports.length;
    }
    
    function getTestResultsCount() public view returns (uint256) {
        return testResults.length;
    }
    
    function getVaccinationRecordsCount() public view returns (uint256) {
        return vaccinationRecords.length;
    }
    
    function getGeneralRecordsCount() public view returns (uint256) {
        return generalRecords.length;
    }
}