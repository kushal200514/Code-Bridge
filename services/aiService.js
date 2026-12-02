/**
 * CodeBridge AI Intelligence & Privacy Guard Service
 * Modular service supporting regex heuristics, magic byte classification,
 * consent-based AI summarization, smart search, and FAQ assistant.
 */

const zlib = require("zlib");

// Common regex patterns for heuristic privacy scanning
const SENSITIVE_PATTERNS = [
    {
        type: "AWS Access Key",
        severity: "Critical",
        regex: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
        description: "AWS Access Key ID detected"
    },
    {
        type: "Private Cryptographic Key",
        severity: "Critical",
        regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
        description: "Private encryption/signing key block found"
    },
    {
        type: "Generic API Key / Secret Token",
        severity: "High",
        regex: /(?:api[_-]?key|secret|auth[_-]?token|bearer)\s*[:=]\s*['"]?([a-zA-Z0-9_\-]{20,80})['"]?/gi,
        description: "Potential API key or authentication token assignment"
    },
    {
        type: "JSON Web Token (JWT)",
        severity: "High",
        regex: /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_\-]{10,}/g,
        description: "JWT session or access token structure found"
    },
    {
        type: "Email Address",
        severity: "Medium",
        regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
        description: "Personally identifiable email address"
    },
    {
        type: "Phone Number",
        severity: "Medium",
        regex: /(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
        description: "Potential phone number"
    },
    {
        type: "US Social Security Number",
        severity: "Critical",
        regex: /\b\d{3}-\d{2}-\d{4}\b/g,
        description: "SSN format detected"
    },
    {
        type: "Credit Card Number",
        severity: "Critical",
        regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b/g,
        description: "Credit card number pattern"
    }
];

// Security vulnerability & unsafe code pattern definitions
const VULNERABILITY_PATTERNS = [
    {
        type: "Code Injection / RCE Risk",
        severity: "Critical",
        regex: /\b(?:eval|execSync|execFile)\s*\(|new\s+Function\s*\(|child_process\.exec\s*\(|os\.system\s*\(|subprocess\.\w+\([^)\n]*shell\s*=\s*True/gi,
        description: "Dynamic code or OS command execution detected — risk of Remote Code Execution (RCE)",
        remediation: "Avoid eval() and shell command concatenation; use safe parameterized APIs."
    },
    {
        type: "SQL Injection Risk",
        severity: "Critical",
        regex: /(?:SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}(?:\+\s*(?:req\.|params|query|body|input|user)|\$\{)/gi,
        description: "Unsanitized user input concatenated into SQL query",
        remediation: "Use parameterized prepared statements or ORM bindings instead of string concatenation."
    },
    {
        type: "Cross-Site Scripting (XSS) Risk",
        severity: "High",
        regex: /\b(?:innerHTML|outerHTML)\s*=|dangerouslySetInnerHTML|document\.write\s*\(/gi,
        description: "Unescaped HTML/DOM injection sink detected",
        remediation: "Use textContent or sanitize HTML before rendering."
    },
    {
        type: "Disabled TLS / SSL Verification",
        severity: "Critical",
        regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|rejectUnauthorized\s*:\s*false|verify\s*=\s*False/gi,
        description: "Certificate validation disabled — vulnerable to Man-in-the-Middle (MitM) attacks",
        remediation: "Keep TLS certificate verification enabled in all network clients."
    },
    {
        type: "Weak / Deprecated Hashing",
        severity: "Medium",
        regex: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(/gi,
        description: "Cryptographically broken MD5/SHA-1 hash algorithm usage",
        remediation: "Upgrade to SHA-256 or bcrypt/Argon2 for password hashing."
    }
];

// File signature magic bytes for robust classification
const FILE_SIGNATURES = [
    { category: "Images", mime: "image/jpeg", magic: [0xFF, 0xD8, 0xFF] },
    { category: "Images", mime: "image/png", magic: [0x89, 0x50, 0x4E, 0x47] },
    { category: "Images", mime: "image/gif", magic: [0x47, 0x49, 0x46, 0x38] },
    { category: "Images", mime: "image/webp", magic: [0x52, 0x49, 0x46, 0x46], offset: 0, subCheck: "WEBP" },
    { category: "Documents", mime: "application/pdf", magic: [0x25, 0x50, 0x44, 0x46] },
    { category: "Archives", mime: "application/zip", magic: [0x50, 0x4B, 0x03, 0x04] },
    { category: "Archives", mime: "application/gzip", magic: [0x1F, 0x8B] },
    { category: "Videos", mime: "video/mp4", magic: [0x00, 0x00, 0x00], offset: 0, subCheck: "ftyp" },
    { category: "Audio", mime: "audio/mpeg", magic: [0x49, 0x44, 0x33] } // ID3
];

class AIService {
    constructor() {
        this.provider = (process.env.AI_PROVIDER || "mock").toLowerCase();
        this.openAiKey = process.env.OPENAI_API_KEY || null;
        this.geminiKey = process.env.GEMINI_API_KEY || null;
    }

    /**
     * Inspect file category via magic bytes and filename extension
     */
    classifyFile(filename, mimeType, buffer) {
        let category = "Other";
        const ext = filename.split(".").pop()?.toLowerCase() || "";

        // Check magic bytes first if buffer is available
        if (buffer && buffer.length >= 4) {
            for (const sig of FILE_SIGNATURES) {
                let matches = true;
                for (let i = 0; i < sig.magic.length; i++) {
                    if (buffer[i] !== sig.magic[i]) {
                        matches = false;
                        break;
                    }
                }
                if (matches) {
                    if (sig.subCheck === "WEBP" && buffer.toString("utf8", 8, 12) !== "WEBP") {
                        matches = false;
                    }
                    if (sig.subCheck === "ftyp" && buffer.toString("utf8", 4, 8) !== "ftyp") {
                        matches = false;
                    }
                }
                if (matches) {
                    category = sig.category;
                    return { category, mimeType: sig.mime, verifiedByMagic: true };
                }
            }
        }

        // Secondary fallback: known extensions and MIME types
        if (["js", "jsx", "ts", "tsx", "py", "java", "c", "cpp", "go", "rs", "html", "css", "json", "yaml", "yml", "sql", "sh"].includes(ext)) {
            category = "Code";
        } else if (["txt", "md", "pdf", "rtf", "odt"].includes(ext)) {
            category = "Documents";
        } else if (["doc", "docx"].includes(ext)) {
            category = "Documents";
        } else if (["xls", "xlsx", "csv", "tsv"].includes(ext)) {
            category = "Spreadsheets";
        } else if (["ppt", "pptx", "key"].includes(ext)) {
            category = "Presentations";
        } else if (["zip", "tar", "gz", "7z", "rar"].includes(ext)) {
            category = "Archives";
        } else if (["jpg", "jpeg", "png", "gif", "webp", "svg", "bmp"].includes(ext)) {
            category = "Images";
        } else if (["mp4", "mov", "avi", "mkv", "webm"].includes(ext)) {
            category = "Videos";
        } else if (["mp3", "wav", "ogg", "flac", "m4a"].includes(ext)) {
            category = "Audio";
        }

        return { category, mimeType: mimeType || "application/octet-stream", verifiedByMagic: false };
    }

    /**
     * Shared regex pattern scanner for Privacy Guard and Vulnerability checks
     */
    runPatternScan(contentString, patternList, filename = "") {
        if (!contentString || typeof contentString !== "string") {
            return { findings: [], categoriesFound: [] };
        }

        const inspectSlice = contentString.slice(0, 500 * 1024);
        const findings = [];
        const categoriesFound = new Set();

        for (const pattern of patternList) {
            pattern.regex.lastIndex = 0;
            let match;
            let countForPattern = 0;

            while ((match = pattern.regex.exec(inspectSlice)) !== null && countForPattern < 5) {
                countForPattern++;
                categoriesFound.add(pattern.type);

                const beforeMatch = inspectSlice.substring(0, match.index);
                const lineNumber = beforeMatch.split("\n").length;

                findings.push({
                    type: pattern.type,
                    severity: pattern.severity,
                    description: pattern.description,
                    ...(pattern.remediation ? { remediation: pattern.remediation } : {}),
                    line: lineNumber,
                    redactedSample: match[0].length > 6
                        ? `${match[0].slice(0, 2)}***${match[0].slice(-2)}`
                        : "***",
                    filename
                });
            }
        }

        return { findings, categoriesFound: Array.from(categoriesFound) };
    }

    /**
     * Privacy Guard scanner
     * Detects sensitive tokens, PII, keys without persisting raw secret values
     */
    scanForPrivacyIssues(contentString, filename = "") {
        if (!contentString || typeof contentString !== "string") {
            return {
                safe: true,
                checked: true,
                findingCount: 0,
                findings: [],
                categoriesFound: []
            };
        }

        const { findings, categoriesFound } = this.runPatternScan(contentString, SENSITIVE_PATTERNS, filename);

        return {
            safe: findings.length === 0,
            checked: true,
            findingCount: findings.length,
            findings,
            categoriesFound,
            filename
        };
    }

    /**
     * Combined Security Vulnerability + Privacy Leak Scanner for AI Summarizer & Upload Guard
     */
    scanForSecurityAndPrivacy(contentString, filename = "") {
        if (!contentString || typeof contentString !== "string") {
            return {
                safe: true,
                checked: true,
                riskLevel: "None",
                findingCount: 0,
                totalWarnings: 0,
                vulnerabilityCount: 0,
                secretLeakCount: 0,
                findings: [],
                categoriesFound: [],
                filename
            };
        }

        const vulnScan = this.runPatternScan(contentString, VULNERABILITY_PATTERNS, filename);
        const privacyScan = this.runPatternScan(contentString, SENSITIVE_PATTERNS, filename);
        const combinedFindings = [...vulnScan.findings, ...privacyScan.findings];
        const categoriesFound = Array.from(new Set([...vulnScan.categoriesFound, ...privacyScan.categoriesFound]));

        let riskLevel = "None";
        if (combinedFindings.some(f => f.severity === "Critical")) riskLevel = "Critical";
        else if (combinedFindings.some(f => f.severity === "High")) riskLevel = "High";
        else if (combinedFindings.length > 0) riskLevel = "Medium";

        return {
            safe: combinedFindings.length === 0,
            checked: true,
            riskLevel,
            findingCount: combinedFindings.length,
            totalWarnings: combinedFindings.length,
            vulnerabilityCount: vulnScan.findings.length,
            secretLeakCount: privacyScan.findings.length,
            findings: combinedFindings,
            categoriesFound,
            filename
        };
    }

    /**
     * Detect whether a Buffer is binary or a structured binary container (PDF, ZIP, media)
     */
    isBinaryBuffer(buffer) {
        if (!buffer || buffer.length === 0) return false;
        const head = buffer.slice(0, 8).toString("latin1");
        if (head.startsWith("%PDF-") || head.startsWith("PK\x03\x04") || head.startsWith("\x89PNG") || head.startsWith("\xFF\xD8\xFF")) {
            return true;
        }
        const sample = buffer.slice(0, 8192);
        let suspiciousBytes = 0;
        for (let i = 0; i < sample.length; i++) {
            const b = sample[i];
            if (b === 0) return true;
            if (b < 32 && b !== 9 && b !== 10 && b !== 13) {
                suspiciousBytes++;
            }
        }
        return suspiciousBytes / sample.length > 0.05;
    }

    /**
     * Detect whether decoded string actually contains raw PDF/binary container syntax
     */
    isBinaryOrContainerText(text) {
        if (!text || typeof text !== "string") return false;
        const trimmed = text.trimStart();
        if (trimmed.startsWith("%PDF-") || trimmed.startsWith("PK\x03\x04")) {
            return true;
        }
        const sample = text.slice(0, 4096);
        let badChars = 0;
        for (let i = 0; i < sample.length; i++) {
            const code = sample.charCodeAt(i);
            if (code === 0 || code === 0xFFFD || (code < 32 && code !== 9 && code !== 10 && code !== 13)) {
                badChars++;
            }
        }
        return badChars / sample.length > 0.03;
    }

    /**
     * Best-effort pure-Node text extractor for text-based PDFs (uncompressed or FlateDecode)
     */
    extractReadablePdfText(buffer) {
        if (!buffer || buffer.length === 0) return "";
        const latin = buffer.toString("latin1");
        const collected = [];

        const extractOperators = (content) => {
            const tjMatches = content.match(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g) || [];
            for (const m of tjMatches) {
                const inner = m.replace(/\)\s*Tj$/, "").slice(1)
                    .replace(/\\n/g, " ")
                    .replace(/\\r/g, " ")
                    .replace(/\\([()\\])/g, "$1");
                if (/[a-zA-Z0-9]{2,}/.test(inner)) collected.push(inner);
            }

            const tjArrayMatches = content.match(/\[(.*?)\]\s*TJ/gs) || [];
            for (const arr of tjArrayMatches) {
                const parts = arr.match(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g) || [];
                const joined = parts.map(p => p.slice(1, -1).replace(/\\([()\\])/g, "$1")).join("");
                if (/[a-zA-Z0-9]{2,}/.test(joined)) collected.push(joined);
            }
        };

        // Try decompressing FlateDecode streams inside PDF
        const streamRegex = /<<([^>]*?)>>\s*stream\r?\n([\s\S]*?)\r?\nendstream/g;
        let match;
        let streamCount = 0;
        while ((match = streamRegex.exec(latin)) !== null && streamCount < 40) {
            streamCount++;
            const dict = match[1];
            // Skip embedded raster image XObjects
            if (/\/Subtype\s*\/Image/.test(dict)) continue;
            const rawStream = Buffer.from(match[2], "latin1");
            if (/\/FlateDecode/.test(dict)) {
                try {
                    const inflated = zlib.inflateSync(rawStream).toString("latin1");
                    extractOperators(inflated);
                } catch {
                    // Ignore malformed or partial streams
                }
            } else {
                extractOperators(match[2]);
            }
        }

        // Also check uncompressed PDF content outside streams
        if (collected.length === 0) {
            extractOperators(latin);
        }

        return collected.join(" ").replace(/\s+/g, " ").trim();
    }

    /**
     * Shared Google Gemini generateContent helper
     */
    async callGeminiSummarizer(parts, filename, fallbackKeyPoints = [], wordCount = null) {
        const activeProvider = (process.env.AI_PROVIDER || this.provider || "mock").toLowerCase();
        const geminiKey = process.env.GEMINI_API_KEY || this.geminiKey;
        const shouldUseGemini = Boolean(geminiKey) && (activeProvider === "gemini" || !process.env.AI_PROVIDER);

        if (!shouldUseGemini) return null;

        try {
            const geminiModel = process.env.GEMINI_MODEL || "gemini-2.5-flash";
            const response = await fetch(
                `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(geminiModel)}:generateContent`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "x-goog-api-key": geminiKey
                    },
                    body: JSON.stringify({
                        systemInstruction: {
                            parts: [{
                                text: "You are a concise, security-focused document summarizer for CodeBridge. Return valid JSON with keys \"summary\" (a clear 2-3 sentence overview describing what the file contains and warning clearly if any security vulnerabilities, unsafe code sinks, or exposed credentials are detected) and \"keyPoints\" (an array of 3 concise takeaway strings). Never repeat raw secrets or credentials verbatim."
                            }]
                        },
                        contents: [{
                            role: "user",
                            parts
                        }],
                        generationConfig: {
                            temperature: 0.3,
                            maxOutputTokens: 400,
                            responseMimeType: "application/json"
                        }
                    })
                }
            );

            if (!response.ok) {
                console.warn(`Gemini API returned status ${response.status}, using heuristic fallback.`);
                return null;
            }

            const data = await response.json();
            const rawOutput = data.candidates?.[0]?.content?.parts?.[0]?.text || "";
            if (!rawOutput.trim()) return null;

            let parsedSummary = rawOutput.trim();
            let parsedPoints = fallbackKeyPoints;

            try {
                const json = JSON.parse(rawOutput);
                if (typeof json.summary === "string" && json.summary.trim()) {
                    parsedSummary = json.summary.trim();
                }
                if (Array.isArray(json.keyPoints) && json.keyPoints.length > 0) {
                    parsedPoints = json.keyPoints.slice(0, 5).map(p => String(p).trim()).filter(Boolean);
                }
            } catch {
                // Keep plain-text response if JSON parsing fails
            }

            return {
                provider: "gemini",
                summary: parsedSummary,
                keyPoints: parsedPoints,
                ...(wordCount !== null ? { wordCount } : {}),
                filename
            };
        } catch (err) {
            console.warn("Gemini AI summarization failed, using heuristic fallback:", err.message);
            return null;
        }
    }

    /**
     * Build clean structured metadata summary when file is binary or non-extractable
     */
    buildBinaryMetadataSummary({ filename, mimeType = "application/octet-stream", category = "Documents", size = 0, sha256Hash = null, isPdf = false, hasGeminiConfigured = false }) {
        const kb = (size / 1024).toFixed(1);
        const pageHint = isPdf
            ? "This PDF contains rasterized/scanned pages or compressed binary streams with no selectable plaintext."
            : `${filename} is a verified ${category} binary file (${kb} KB).`;

        const summary = isPdf
            ? `${filename} (${kb} KB) is a binary/image-based PDF document. ${hasGeminiConfigured ? "AI content analysis was unavailable for this payload; metadata is shown below." : "Connect a Gemini API key (AI_PROVIDER=gemini) to read and summarize visual/scanned PDF pages automatically."}`
            : pageHint;

        const keyPoints = [
            `File Format: ${mimeType || (isPdf ? "application/pdf" : "application/octet-stream")}`,
            `Category: ${category}`,
            `Size: ${kb} KB`
        ];
        if (sha256Hash) {
            keyPoints.push(`SHA-256 Integrity: ${sha256Hash.slice(0, 16)}...`);
        }

        return {
            provider: isPdf ? "pdf-metadata" : "binary-metadata",
            summary,
            keyPoints,
            filename,
            category
        };
    }

    /**
     * Buffer-aware Summarization (supports PDFs, Images, and Text files)
     */
    async summarizeBuffer(buffer, meta = {}) {
        const { filename = "file", mimeType = "", category = "Other", size = buffer?.length || 0, sha256Hash = null } = meta;
        if (!buffer || buffer.length === 0) {
            return { summary: "Empty file.", keyPoints: [], filename, category };
        }

        const head = buffer.slice(0, 8).toString("latin1");
        const isPdf = head.startsWith("%PDF-") || mimeType === "application/pdf" || /\.pdf$/i.test(filename);
        const isSupportedImage = ["image/png", "image/jpeg", "image/webp", "image/gif"].includes(mimeType);

        const activeProvider = (process.env.AI_PROVIDER || this.provider || "mock").toLowerCase();
        const geminiKey = process.env.GEMINI_API_KEY || this.geminiKey;
        const hasGeminiConfigured = Boolean(geminiKey) && (activeProvider === "gemini" || !process.env.AI_PROVIDER);

        // 1. If PDF or Image and Gemini is configured (within 8MB inline payload cap), let Gemini analyze directly!
        if ((isPdf || isSupportedImage) && hasGeminiConfigured && buffer.length <= 8 * 1024 * 1024) {
            const inlineMime = isPdf ? "application/pdf" : mimeType;
            const geminiResult = await this.callGeminiSummarizer(
                [
                    { text: `Analyze and summarize this ${isPdf ? "PDF document" : "image"} (${filename}):` },
                    { inlineData: { mimeType: inlineMime, data: buffer.toString("base64") } }
                ],
                filename,
                [`Format: ${inlineMime}`, `Size: ${(size / 1024).toFixed(1)} KB`]
            );
            if (geminiResult) return geminiResult;
        }

        // 2. For PDFs without Gemini (or if Gemini failed), extract text operators if selectable text exists
        if (isPdf) {
            const extractedText = this.extractReadablePdfText(buffer);
            if (extractedText.length >= 30) {
                return await this.summarizeText(extractedText, filename);
            }
            return this.buildBinaryMetadataSummary({
                filename,
                mimeType: mimeType || "application/pdf",
                category: "Documents",
                size,
                sha256Hash,
                isPdf: true,
                hasGeminiConfigured
            });
        }

        // 3. For non-PDF binary files (images, archives, executables, etc.)
        if (this.isBinaryBuffer(buffer)) {
            return this.buildBinaryMetadataSummary({
                filename,
                mimeType,
                category,
                size,
                sha256Hash,
                isPdf: false,
                hasGeminiConfigured
            });
        }

        // 4. Plaintext / Code / Markdown / JSON / CSV
        return await this.summarizeText(buffer.toString("utf8"), filename);
    }

    /**
     * Document Summarization (consent-based)
     */
    async summarizeText(text, filename = "") {
        if (!text || text.trim().length === 0) {
            return { summary: "Empty document.", keyPoints: [] };
        }

        // Guard against raw PDF/binary bytes accidentally routed as text
        if (this.isBinaryOrContainerText(text)) {
            const isPdf = text.trimStart().startsWith("%PDF-") || /\.pdf$/i.test(filename);
            const activeProvider = (process.env.AI_PROVIDER || this.provider || "mock").toLowerCase();
            const geminiKey = process.env.GEMINI_API_KEY || this.geminiKey;
            return this.buildBinaryMetadataSummary({
                filename: filename || "document",
                mimeType: isPdf ? "application/pdf" : "application/octet-stream",
                category: isPdf ? "Documents" : "Other",
                size: Buffer.byteLength(text, "utf8"),
                isPdf,
                hasGeminiConfigured: Boolean(geminiKey) && (activeProvider === "gemini" || !process.env.AI_PROVIDER)
            });
        }

        const safeSnippet = text.slice(0, 8000); // 8KB cap
        const securityReport = this.scanForSecurityAndPrivacy(text, filename);

        // Local Heuristic / Extractive Fallback Summary
        const sentences = safeSnippet.split(/(?<=[.?!])\s+/).filter(s => s.trim().length > 20);
        const keySentences = sentences.slice(0, 4);

        const fallbackSummary = {
            provider: "heuristic",
            summary: keySentences.length > 0 
                ? keySentences.join(" ") 
                : safeSnippet.slice(0, 200) + "...",
            keyPoints: sentences.slice(0, 3).map(s => s.trim()),
            wordCount: text.split(/\s+/).length,
            securityReport,
            filename
        };

        const activeProvider = (process.env.AI_PROVIDER || this.provider || "mock").toLowerCase();
        const openAiKey = process.env.OPENAI_API_KEY || this.openAiKey;
        const wordCount = text.split(/\s+/).length;

        const geminiResult = await this.callGeminiSummarizer(
            [{ text: `Summarize this file (${filename}) and highlight any security vulnerabilities or credential risks without repeating raw secrets:\n\n${safeSnippet}` }],
            filename,
            sentences.slice(0, 3).map(s => s.trim()),
            wordCount
        );
        if (geminiResult) {
            return { ...geminiResult, securityReport };
        }

        // If OpenAI provider is configured and available
        if (activeProvider === "openai" && openAiKey) {
            try {
                const response = await fetch("https://api.openai.com/v1/chat/completions", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Authorization": `Bearer ${openAiKey}`
                    },
                    body: JSON.stringify({
                        model: "gpt-4o-mini",
                        messages: [
                            { role: "system", content: "You are a concise security-conscious file summarizer. Return a 2-3 sentence overview warning about any vulnerabilities or exposed credentials followed by 3 key bullet points." },
                            { role: "user", content: `Summarize this document (${filename}):\n\n${safeSnippet}` }
                        ],
                        max_tokens: 250
                    })
                });
                if (response.ok) {
                    const data = await response.json();
                    const resultText = data.choices?.[0]?.message?.content || "";
                    return {
                        provider: "openai",
                        summary: resultText,
                        keyPoints: keySentences,
                        wordCount,
                        securityReport,
                        filename
                    };
                }
            } catch (err) {
                console.warn("External AI summarization failed, using heuristic fallback:", err.message);
            }
        }

        return fallbackSummary;
    }

    /**
     * Smart Search across transfer file metadata and permitted previews
     */
    searchFiles(query, filesList) {
        if (!query || !filesList || !Array.isArray(filesList)) {
            return filesList || [];
        }

        const q = query.toLowerCase().trim();
        return filesList.filter(file => {
            const nameMatch = file.originalName?.toLowerCase().includes(q) || file.name?.toLowerCase().includes(q);
            const categoryMatch = file.category?.toLowerCase().includes(q);
            const mimeMatch = file.mimeType?.toLowerCase().includes(q) || file.type?.toLowerCase().includes(q);
            const summaryMatch = file.summary?.toLowerCase().includes(q);

            return nameMatch || categoryMatch || mimeMatch || summaryMatch;
        });
    }

    /**
     * AI Transfer Assistant (In-App FAQ and Guided Explanations)
     */
    answerAssistantQuery(query, transferState = {}) {
        const q = (query || "").toLowerCase();

        if (q.includes("send") || q.includes("how to send")) {
            return {
                answer: "To send files: 1. Click 'Send Files' to create a transfer. 2. A 6-digit code and QR code are generated. 3. Select your files. 4. When the receiver connects and enters the code, approve their join request. 5. Upload your files for them to download.",
                suggestedAction: "SEND_FILES"
            };
        }

        if (q.includes("code") || q.includes("6-digit") || q.includes("temporary code")) {
            return {
                answer: "The 6-digit code is a temporary cryptographic identifier used to pair the sender and receiver. It expires automatically in 10 minutes and does not grant direct file download without sender approval.",
                suggestedAction: "INFO"
            };
        }

        if (q.includes("expire") || q.includes("expired") || q.includes("time")) {
            return {
                answer: "All transfers on CodeBridge have a strict 10-minute lifetime. Once expired, all metadata and files on disk or object storage are immediately purged by automated background cleanup.",
                suggestedAction: "EXPIRY_INFO"
            };
        }

        if (q.includes("approval") || q.includes("approve") || q.includes("reject")) {
            return {
                answer: "Sender Approval prevents unauthorized users from grabbing files even if they guess a code. When a receiver enters your code, you receive a real-time notification to either Approve or Reject their connection.",
                suggestedAction: "APPROVAL_INFO"
            };
        }

        if (q.includes("revoke") || q.includes("stop") || q.includes("cancel")) {
            return {
                answer: "You can revoke access at any time using the 'Revoke Access' button. This immediately terminates the receiver's session, disconnects their real-time socket, and renders all download tokens permanently invalid.",
                suggestedAction: "REVOKE_ACTION"
            };
        }

        if (q.includes("encryption") || q.includes("e2e") || q.includes("end-to-end") || q.includes("e2ee")) {
            return {
                answer: "In End-to-End Encryption (E2EE) mode, your files are encrypted directly in your browser using AES-GCM-256 before being uploaded. The server stores ciphertext and never possesses your decryption key.",
                suggestedAction: "E2EE_INFO"
            };
        }

        if (q.includes("privacy guard") || q.includes("sensitive") || q.includes("scan")) {
            return {
                answer: "AI Privacy Guard scans your files locally before upload to detect exposed API keys, private keys, passwords, emails, phone numbers, and SSNs. You can review any findings before sending.",
                suggestedAction: "PRIVACY_GUARD_INFO"
            };
        }

        if (q.includes("compression") || q.includes("compress") || q.includes("size")) {
            return {
                answer: "Smart Compression analyzes your files and suggests compressing text, log, JSON, and uncompressed documents before upload to save bandwidth and transfer faster.",
                suggestedAction: "COMPRESSION_INFO"
            };
        }

        return {
            answer: "CodeBridge provides secure, temporary, accountless file sharing with 10-minute expiry, sender approval, one-time downloads, and optional browser-based end-to-end encryption. Ask me about sending files, receiver approval, encryption, or file privacy!",
            suggestedAction: "GENERAL_HELP"
        };
    }

    /**
     * Smart Compression Recommendations
     */
    getCompressionRecommendation(filename, sizeBytes, mimeType = "") {
        const ext = filename.split(".").pop()?.toLowerCase() || "";
        const alreadyCompressedExts = ["zip", "gz", "7z", "rar", "jpg", "jpeg", "png", "webp", "mp4", "mkv", "mp3", "aac"];
        const compressibleExts = ["txt", "log", "json", "csv", "xml", "html", "css", "js", "ts", "svg", "bmp", "pdf", "docx"];

        const isAlreadyCompressed = alreadyCompressedExts.includes(ext) || mimeType.includes("zip") || mimeType.includes("jpeg") || mimeType.includes("mp4");
        const isCompressible = compressibleExts.includes(ext) || mimeType.includes("text") || mimeType.includes("json");

        if (isAlreadyCompressed) {
            return {
                shouldCompress: false,
                reason: "This file format is already compressed. Recompressing will not yield significant size reduction.",
                estimatedSavings: "0%"
            };
        }

        if (isCompressible && sizeBytes > 50 * 1024) { // > 50KB
            const estimatedPercent = ext === "csv" || ext === "json" || ext === "txt" ? 65 : 40;
            return {
                shouldCompress: true,
                reason: `Uncompressed document format detected. Compressing before transfer could save approximately ~${estimatedPercent}% in size and bandwidth.`,
                estimatedSavings: `~${estimatedPercent}%`,
                suggestedFormat: "ZIP / Deflate"
            };
        }

        return {
            shouldCompress: false,
            reason: "File size is small enough that compression overhead provides minimal benefit.",
            estimatedSavings: "<5%"
        };
    }
}

module.exports = new AIService();
