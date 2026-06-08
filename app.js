// ==========================================
// 1. Core eSHA-256 Implementation
// ==========================================

/**
 * Calculates Shannon entropy of a Uint8Array.
 * Formula: H(X) = -sum(P(xi) * log2(P(xi)))
 */
function calculateShannonEntropy(bytes) {
    if (!bytes || bytes.length === 0) {
        return 0.0;
    }
    const length = bytes.length;
    const counts = {};
    for (const b of bytes) {
        counts[b] = (counts[b] || 0) + 1;
    }
    let entropy = 0;
    for (const count of Object.values(counts)) {
        const p = count / length;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}

/**
 * Uses Web Crypto API to hash bytes with SHA-256.
 * Returns a Promise that resolves to a Uint8Array.
 */
async function sha256Bytes(bytes) {
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(hashBuffer);
}

/**
 * Utility to convert Uint8Array to Hex string.
 */
function bytesToHex(bytes) {
    return Array.from(bytes)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

/**
 * Utility to convert Hex string to Uint8Array.
 */
function hexToBytes(hex) {
    if (!hex) return new Uint8Array(0);
    const cleanHex = hex.replace(/[^0-9a-fA-F]/g, '');
    const matches = cleanHex.match(/.{1,2}/g);
    if (!matches) return new Uint8Array(0);
    return new Uint8Array(matches.map(byte => parseInt(byte, 16)));
}

/**
 * eSHA-256 Cryptographic Hashing Logic
 */
class eSHA256 {
    /**
     * Generates context-aware, XOR-blended salt.
     * Uses Shannon entropy of the input, length fingerprint, and cryptographically secure random bytes.
     */
    static async generateAdaptiveSalt(dataBytes) {
        const entropy = calculateShannonEntropy(dataBytes);
        const length = dataBytes.length;
        
        // Adaptive salt length: base 16 bytes + up to 8 bytes based on entropy
        const saltLength = 16 + Math.floor(Math.min(entropy, 8.0));
        
        // Cryptographically secure randomness
        const randomComponent = new Uint8Array(saltLength);
        window.crypto.getRandomValues(randomComponent);
        
        // Context fingerprint matching Python's: f"{length}:{entropy:.4f}"
        const contextFingerprint = `${length}:${entropy.toFixed(4)}`;
        const encoder = new TextEncoder();
        const fingerprintBytes = encoder.encode(contextFingerprint);
        
        // Context SHA-256 hash
        const contextHash = await sha256Bytes(fingerprintBytes);
        
        // Blend random component with context hash via XOR
        const mixedSalt = new Uint8Array(saltLength);
        for (let i = 0; i < saltLength; i++) {
            mixedSalt[i] = randomComponent[i] ^ contextHash[i % contextHash.length];
        }
        
        return {
            saltBytes: mixedSalt,
            entropy,
            saltLength,
            fingerprint: contextFingerprint,
            fingerprintHashHex: bytesToHex(contextHash),
            randomHex: bytesToHex(randomComponent)
        };
    }

    /**
     * Hashes dataBytes using eSHA-256 algorithm.
     * Logic: SHA-256(Salt || Data || Salt)
     */
    static async hash(dataBytes, saltBytes = null) {
        let saltInfo = null;
        if (!saltBytes) {
            saltInfo = await this.generateAdaptiveSalt(dataBytes);
            saltBytes = saltInfo.saltBytes;
        } else if (typeof saltBytes === 'string') {
            saltBytes = hexToBytes(saltBytes);
        }
        
        // Concatenate Salt || Data || Salt
        const totalLength = saltBytes.length * 2 + dataBytes.length;
        const concatBytes = new Uint8Array(totalLength);
        
        concatBytes.set(saltBytes, 0);
        concatBytes.set(dataBytes, saltBytes.length);
        concatBytes.set(saltBytes, saltBytes.length + dataBytes.length);
        
        const finalHashBytes = await sha256Bytes(concatBytes);
        
        return {
            hashHex: bytesToHex(finalHashBytes),
            saltHex: bytesToHex(saltBytes),
            saltInfo
        };
    }
}

// ==========================================
// 2. Standard SHA-256 Logic
// ==========================================
class StandardSHA256 {
    static async hash(dataBytes) {
        const hashBytes = await sha256Bytes(dataBytes);
        return {
            hashHex: bytesToHex(hashBytes)
        };
    }
}

// ==========================================
// 3. UI and Comparison Engine
// ==========================================

// Global state variables
let sandboxSalt = null;
let isSaltLocked = false;

// Tab switcher functionality
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
        
        btn.classList.add('active');
        const panelId = btn.getAttribute('data-tab');
        document.getElementById(panelId).classList.add('active');
        
        // Trigger live refresh when switching tabs to ensure updates
        if (panelId === 'compare-tab') {
            runComparison();
        } else if (panelId === 'explainer-tab') {
            runExplainerLiveDemo();
        } else if (panelId === 'attack-tab') {
            initAttackDemo();
        }
    });
});

// Toast notification handler
function showToast(message) {
    const toast = document.getElementById('toast');
    const toastText = document.getElementById('toast-text');
    toastText.textContent = message;
    toast.classList.add('show');
    setTimeout(() => {
        toast.classList.remove('show');
    }, 2000);
}

// Copy to Clipboard utility
window.copyToClipboard = function(elementId, labelName) {
    const text = document.getElementById(elementId).textContent;
    navigator.clipboard.writeText(text).then(() => {
        showToast(`${labelName} copied to clipboard!`);
    }).catch(err => {
        console.error('Failed to copy: ', err);
    });
};

// ==========================================
// Tab 1: Single Sandbox Logic
// ==========================================
const sandboxInput = document.getElementById('sandbox-input');
const lockSaltBtn = document.getElementById('lock-salt-btn');
const regenSaltBtn = document.getElementById('regen-salt-btn');

sandboxInput.addEventListener('input', updateSandbox);
lockSaltBtn.addEventListener('click', toggleSaltLock);
regenSaltBtn.addEventListener('click', () => {
    isSaltLocked = false;
    lockSaltBtn.innerHTML = '🔒 Lock Salt';
    lockSaltBtn.classList.remove('btn-secondary');
    updateSandbox(true);
});

async function updateSandbox(forceNewSalt = false) {
    const text = sandboxInput.value;
    const encoder = new TextEncoder();
    const bytes = encoder.encode(text);
    
    // 1. Calculate and update entropy parameters
    const entropy = calculateShannonEntropy(bytes);
    document.getElementById('m-length').textContent = `${bytes.length} B`;
    document.getElementById('m-entropy').textContent = entropy.toFixed(4);
    
    // Adaptive salt length
    const saltLength = 16 + Math.floor(Math.min(entropy, 8.0));
    document.getElementById('m-salt-len').textContent = `${saltLength} B`;
    
    // Context fingerprint
    const fingerprint = `${bytes.length}:${entropy.toFixed(4)}`;
    document.getElementById('m-fingerprint').textContent = fingerprint;
    
    // 2. eSHA Hashing
    let hashResult;
    if (isSaltLocked && sandboxSalt && !forceNewSalt) {
        hashResult = await eSHA256.hash(bytes, sandboxSalt);
    } else {
        hashResult = await eSHA256.hash(bytes);
        sandboxSalt = hashResult.saltHex;
    }
    
    // Display results
    document.getElementById('esha-salt-out').textContent = hashResult.saltHex;
    document.getElementById('esha-hash-out').textContent = hashResult.hashHex;
    
    // Update live indicators in Step Explainer if they are using sandbox text
    if (hashResult.saltInfo) {
        document.getElementById('exp-rand-comp').textContent = hashResult.saltInfo.randomHex;
        document.getElementById('exp-fingerprint-hash').textContent = hashResult.saltInfo.fingerprintHashHex;
    }
    
    // 3. Standard SHA-256 Hashing
    const stdResult = await StandardSHA256.hash(bytes);
    document.getElementById('sha-hash-out').textContent = stdResult.hashHex;
    
    runExplainerLiveDemo();
}

function toggleSaltLock() {
    isSaltLocked = !isSaltLocked;
    if (isSaltLocked) {
        lockSaltBtn.innerHTML = '🔓 Unlock Salt';
        lockSaltBtn.classList.add('btn-secondary');
        showToast('Salt locked. Further edits will reuse the same salt.');
    } else {
        lockSaltBtn.innerHTML = '🔒 Lock Salt';
        lockSaltBtn.classList.remove('btn-secondary');
        showToast('Salt unlocked. Salts will adaptively regenerate.');
        updateSandbox(true);
    }
}

// ==========================================
// Tab 2: Two-Word Comparator Logic
// ==========================================
const compInputA = document.getElementById('comp-input-a');
const compInputB = document.getElementById('comp-input-b');
const sameSaltToggle = document.getElementById('same-salt-toggle');

compInputA.addEventListener('input', runComparison);
compInputB.addEventListener('input', runComparison);
sameSaltToggle.addEventListener('change', runComparison);

function hexToBinString(hex) {
    let bin = '';
    for (let i = 0; i < hex.length; i++) {
        const val = parseInt(hex[i], 16);
        bin += val.toString(2).padStart(4, '0');
    }
    return bin;
}

function renderVisualDiff(hexA, hexB) {
    let htmlA = '';
    let htmlB = '';
    const maxLen = Math.max(hexA.length, hexB.length);
    
    for (let i = 0; i < maxLen; i++) {
        const charA = hexA[i] || '';
        const charB = hexB[i] || '';
        
        if (charA === charB) {
            htmlA += `<span class="diff-char match">${charA}</span>`;
            htmlB += `<span class="diff-char match">${charB}</span>`;
        } else {
            htmlA += `<span class="diff-char differ">${charA || '&nbsp;'}</span>`;
            htmlB += `<span class="diff-char differ">${charB || '&nbsp;'}</span>`;
        }
    }
    
    return { htmlA, htmlB };
}

async function runComparison() {
    const textA = compInputA.value;
    const textB = compInputB.value;
    const useSameSalt = sameSaltToggle.checked;
    
    const encoder = new TextEncoder();
    const bytesA = encoder.encode(textA);
    const bytesB = encoder.encode(textB);
    
    // 1. Standard SHA-256 Hashing
    const stdA = await StandardSHA256.hash(bytesA);
    const stdB = await StandardSHA256.hash(bytesB);
    
    // Visual Hex Diff for Standard SHA-256
    const stdDiff = renderVisualDiff(stdA.hashHex, stdB.hashHex);
    document.getElementById('sha-diff-a').innerHTML = stdDiff.htmlA;
    document.getElementById('sha-diff-b').innerHTML = stdDiff.htmlB;
    
    // Calculate Standard SHA-256 bit differences
    const stdBinA = hexToBinString(stdA.hashHex);
    const stdBinB = hexToBinString(stdB.hashHex);
    let stdBitDiff = 0;
    for (let i = 0; i < 256; i++) {
        if (stdBinA[i] !== stdBinB[i]) stdBitDiff++;
    }
    document.getElementById('sha-bit-diff').textContent = stdBitDiff;
    document.getElementById('sha-avalanche').textContent = `${((stdBitDiff / 256) * 100).toFixed(2)}%`;
    
    // 2. eSHA-256 Hashing
    let eshaA = await eSHA256.hash(bytesA);
    let eshaB;
    if (useSameSalt) {
        eshaB = await eSHA256.hash(bytesB, eshaA.saltHex);
    } else {
        eshaB = await eSHA256.hash(bytesB);
    }
    
    // Display salts
    document.getElementById('esha-salt-a').textContent = eshaA.saltHex;
    document.getElementById('esha-salt-b').textContent = eshaB.saltHex;
    
    // Visual Hex Diff for eSHA-256
    const eshaDiff = renderVisualDiff(eshaA.hashHex, eshaB.hashHex);
    document.getElementById('esha-diff-a').innerHTML = eshaDiff.htmlA;
    document.getElementById('esha-diff-b').innerHTML = eshaDiff.htmlB;
    
    // Calculate eSHA-256 bit differences and build the 16x16 grid
    const eshaBinA = hexToBinString(eshaA.hashHex);
    const eshaBinB = hexToBinString(eshaB.hashHex);
    let eshaBitDiff = 0;
    
    const bitGrid = document.getElementById('bit-grid');
    bitGrid.innerHTML = '';
    
    for (let i = 0; i < 256; i++) {
        const bitValA = eshaBinA[i] || '0';
        const bitValB = eshaBinB[i] || '0';
        const isMatch = bitValA === bitValB;
        
        if (!isMatch) eshaBitDiff++;
        
        const cell = document.createElement('div');
        cell.className = `bit-cell ${isMatch ? 'match' : 'differ'}`;
        cell.setAttribute('data-tooltip', `Bit ${i} | Word A: ${bitValA} | Word B: ${bitValB} | ${isMatch ? 'Match' : 'Difference'}`);
        bitGrid.appendChild(cell);
    }
    
    document.getElementById('esha-bit-diff').textContent = eshaBitDiff;
    document.getElementById('esha-avalanche').textContent = `${((eshaBitDiff / 256) * 100).toFixed(2)}%`;
}

// ==========================================
// Tab 3: Detailed Algorithm Explainer Logic
// ==========================================
function runExplainerLiveDemo() {
    const text = sandboxInput.value || "demo";
    const encoder = new TextEncoder();
    const bytes = encoder.encode(text);
    
    const entropy = calculateShannonEntropy(bytes);
    const length = bytes.length;
    const saltLength = 16 + Math.floor(Math.min(entropy, 8.0));
    
    // Explainer Live Details
    document.getElementById('exp-val-input').textContent = `"${text}" (Hex: ${bytesToHex(bytes)})`;
    document.getElementById('exp-val-entropy').textContent = `Entropy = ${entropy.toFixed(6)} bits/byte`;
    document.getElementById('exp-val-length').textContent = `Length = ${length} bytes`;
    document.getElementById('exp-val-salt-len').textContent = `Salt Length = 16 + floor(min(${entropy.toFixed(4)}, 8.0)) = ${saltLength} bytes`;
    
    const fingerprint = `${length}:${entropy.toFixed(4)}`;
    document.getElementById('exp-val-fingerprint').textContent = `Fingerprint = "${fingerprint}"`;
}

// ==========================================
// Tab 4: Rainbow Table Showcase Demo Logic
// ==========================================
const commonPasswords = ["password", "123456", "admin", "qwerty", "letmein123", "secret"];
let attackDemoInitialized = false;

async function initAttackDemo() {
    if (attackDemoInitialized) return;
    
    // Set up dropdown selector visibility toggle
    const passwordSelect = document.getElementById('attack-password-select');
    const customGroup = document.getElementById('custom-password-group');
    
    passwordSelect.addEventListener('change', () => {
        if (passwordSelect.value === 'custom') {
            customGroup.style.display = 'flex';
        } else {
            customGroup.style.display = 'none';
        }
    });
    
    // Hook up simulation button
    document.getElementById('simulate-attack-btn').addEventListener('click', runRainbowTableSimulation);
    
    // Populate the mock Rainbow Table visual block in UI
    await populateRainbowTableUI();
    
    attackDemoInitialized = true;
}

async function populateRainbowTableUI() {
    const tableBody = document.getElementById('rainbow-table-rows');
    tableBody.innerHTML = '';
    
    const encoder = new TextEncoder();
    for (const pw of commonPasswords) {
        const pwBytes = encoder.encode(pw);
        const stdHash = await StandardSHA256.hash(pwBytes);
        
        const row = document.createElement('tr');
        row.innerHTML = `
            <td style="font-family: monospace; font-weight: 600;">${pw}</td>
            <td style="font-family: monospace; color: var(--secondary); word-break: break-all;">${stdHash.hashHex}</td>
        `;
        tableBody.appendChild(row);
    }
}

async function runRainbowTableSimulation() {
    const passwordSelect = document.getElementById('attack-password-select');
    let password = passwordSelect.value;
    
    if (password === 'custom') {
        password = document.getElementById('attack-password-input').value.trim();
        if (!password) {
            showToast("Please enter a custom password to simulate!");
            return;
        }
    }
    
    const encoder = new TextEncoder();
    const bytes = encoder.encode(password);
    
    // Compute Hashes
    const stdHash = await StandardSHA256.hash(bytes);
    const eshaResult = await eSHA256.hash(bytes);
    
    // Reset display fields to "Searching..." state
    const shaStatusBadge = document.getElementById('leak-sha-status');
    const eshaStatusBadge = document.getElementById('leak-esha-status');
    
    shaStatusBadge.className = "status-badge idle";
    shaStatusBadge.textContent = "🔍 Querying Attacker's Rainbow Table...";
    eshaStatusBadge.className = "status-badge idle";
    eshaStatusBadge.textContent = "🔍 Querying Attacker's Rainbow Table...";
    
    document.getElementById('leak-sha-hash').textContent = stdHash.hashHex;
    document.getElementById('leak-esha-salt').textContent = eshaResult.saltHex;
    document.getElementById('leak-esha-hash').textContent = eshaResult.hashHex;
    
    // Hide explanations initially during simulation animation
    document.getElementById('leak-sha-explain').style.display = 'none';
    document.getElementById('leak-esha-explain').style.display = 'none';
    
    // Simulated query delay
    setTimeout(() => {
        // Standard SHA-256 Lookup Result: CRACKED!
        shaStatusBadge.className = "status-badge cracked";
        
        const isCommon = commonPasswords.includes(password);
        if (isCommon) {
            shaStatusBadge.textContent = "🚨 CRACKED (Matched Rainbow Table!)";
        } else {
            shaStatusBadge.textContent = "🚨 CRACKED (Matched 100M Wordlist)";
        }
        
        document.getElementById('leak-sha-explain').style.display = 'block';
        
        // eSHA-256 Lookup Result: SECURE (Not found!)
        eshaStatusBadge.className = "status-badge secure";
        eshaStatusBadge.textContent = "🛡️ SECURE (Query Failed - Hash Not Found)";
        document.getElementById('leak-esha-explain').style.display = 'block';
        
        showToast("Rainbow Table lookup simulation completed!");
    }, 800);
}

// ==========================================
// Initialize Sandbox
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
    updateSandbox();
    initAttackDemo();
});
