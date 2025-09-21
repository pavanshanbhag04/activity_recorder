// Backend - Advanced Cheating Detection System
// Node.js + Express implementation with comprehensive monitoring

const express = require('express');
const cors = require('cors');
const fs = require('fs').promises;
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

// ================================
// ADVANCED CHEATING DETECTION ENGINE
// ================================

class CheatDetectionEngine {
    constructor() {
        this.sessions = new Map();
        this.detectionRules = this.initializeDetectionRules();
        this.mlModel = new BehavioralAnalysisModel();
        this.alertThresholds = {
            critical: 10,
            high: 5,
            medium: 3
        };
    }

    initializeDetectionRules() {
        return {
            // Typing behavior rules
            typing: {
                maxWPM: 120,
                burstThreshold: 150,
                minThinkingTime: 5000,
                maxChunkSize: 50,
                suspiciousPatterns: [
                    /function\s+\w+\s*\([^)]*\)\s*\{[^}]*\}/g, // Complete function patterns
                    /import\s+.*from.*['"`]/g, // Import statements
                    /class\s+\w+.*\{/g // Class definitions
                ]
            },
            
            // Focus and attention rules
            focus: {
                maxTabSwitches: 3,
                maxFocusLossTime: 30000, // 30 seconds
                suspiciousTabSwitchPattern: 5 // switches in 60 seconds
            },
            
            // Time-based rules
            timing: {
                minSolutionTime: 30000, // 30 seconds minimum
                maxInactivityTime: 300000, // 5 minutes
                quickSubmissionThreshold: 60000 // 1 minute
            },
            
            // Content analysis rules
            content: {
                minCodeLength: 20,
                maxSimilarityThreshold: 0.85, // Code similarity
                suspiciousKeywords: ['stackoverflow', 'github', 'copy', 'paste']
            }
        };
    }

    // Main detection method called for every event
    analyzeEvent(sessionId, eventData) {
        const session = this.getOrCreateSession(sessionId);
        session.events.push(eventData);
        
        const detections = [];
        
        // Run all detection algorithms
        detections.push(...this.analyzeTypingBehavior(session, eventData));
        detections.push(...this.analyzeFocusBehavior(session, eventData));
        detections.push(...this.analyzeTimingBehavior(session, eventData));
        detections.push(...this.analyzeContentBehavior(session, eventData));
        detections.push(...this.analyzeNetworkBehavior(session, eventData));
        
        // ML-based behavioral analysis
        const mlDetections = this.mlModel.analyze(session);
        detections.push(...mlDetections);
        
        // Update session with new detections
        session.detections.push(...detections);
        
        // Calculate risk score
        session.riskScore = this.calculateRiskScore(session);
        
        // Trigger alerts if necessary
        this.checkAlertThresholds(session);
        
        return {
            detections,
            riskScore: session.riskScore,
            alertLevel: this.getRiskLevel(session.riskScore)
        };
    }

    // ================================
    // TYPING BEHAVIOR ANALYSIS
    // ================================
    
    analyzeTypingBehavior(session, event) {
        const detections = [];
        
        if (event.type === 'keystroke') {
            // Calculate real-time WPM
            const wpm = this.calculateWPM(session);
            if (wpm > this.detectionRules.typing.maxWPM) {
                detections.push({
                    type: 'high_typing_speed',
                    severity: 'high',
                    details: { wpm, threshold: this.detectionRules.typing.maxWPM },
                    timestamp: event.timestamp
                });
            }
            
            // Detect typing bursts
            const burstWPM = this.calculateBurstWPM(session);
            if (burstWPM > this.detectionRules.typing.burstThreshold) {
                detections.push({
                    type: 'typing_burst',
                    severity: 'critical',
                    details: { burstWPM, duration: '5s window' },
                    timestamp: event.timestamp
                });
            }
            
            // Analyze keystroke patterns
            const patterns = this.analyzeKeystrokePatterns(session);
            detections.push(...patterns);
        }
        
        if (event.type === 'paste_attempt') {
            detections.push({
                type: 'paste_attempt',
                severity: 'critical',
                details: { dataLength: event.dataLength },
                timestamp: event.timestamp
            });
            
            // Analyze pasted content patterns
            if (event.dataLength > this.detectionRules.typing.maxChunkSize) {
                detections.push({
                    type: 'large_text_insertion',
                    severity: 'critical',
                    details: { size: event.dataLength },
                    timestamp: event.timestamp
                });
            }
        }
        
        return detections;
    }

    // ================================
    // FOCUS BEHAVIOR ANALYSIS
    // ================================
    
    analyzeFocusBehavior(session, event) {
        const detections = [];
        
        if (event.type === 'focus_loss' || event.type === 'tab_switch') {
            session.focusEvents = (session.focusEvents || 0) + 1;
            
            // Check for excessive tab switching
            if (session.focusEvents > this.detectionRules.focus.maxTabSwitches) {
                detections.push({
                    type: 'excessive_tab_switching',
                    severity: 'high',
                    details: { totalSwitches: session.focusEvents },
                    timestamp: event.timestamp
                });
            }
            
            // Analyze focus patterns
            const focusPattern = this.analyzeFocusPatterns(session);
            if (focusPattern.suspicious) {
                detections.push({
                    type: 'suspicious_focus_pattern',
                    severity: 'medium',
                    details: focusPattern,
                    timestamp: event.timestamp
                });
            }
        }
        
        return detections;
    }

    // ================================
    // TIMING BEHAVIOR ANALYSIS
    // ================================
    
    analyzeTimingBehavior(session, event) {
        const detections = [];
        
        if (event.type === 'solution_submission') {
            const timeSpent = event.timeSpent;
            
            // Check if solution was submitted too quickly
            if (timeSpent < this.detectionRules.timing.quickSubmissionThreshold) {
                detections.push({
                    type: 'quick_submission',
                    severity: 'high',
                    details: { timeSpent, threshold: this.detectionRules.timing.quickSubmissionThreshold },
                    timestamp: event.timestamp
                });
            }
            
            // Analyze thinking time
            const firstKeystroke = session.events.find(e => e.type === 'keystroke');
            if (firstKeystroke) {
                const thinkingTime = firstKeystroke.timestamp - session.startTime;
                if (thinkingTime < this.detectionRules.typing.minThinkingTime) {
                    detections.push({
                        type: 'insufficient_thinking_time',
                        severity: 'medium',
                        details: { thinkingTime, threshold: this.detectionRules.typing.minThinkingTime },
                        timestamp: event.timestamp
                    });
                }
            }
        }
        
        // Check for inactivity patterns
        const inactivity = this.analyzeInactivityPatterns(session);
        if (inactivity.suspicious) {
            detections.push({
                type: 'suspicious_inactivity',
                severity: 'medium',
                details: inactivity,
                timestamp: event.timestamp
            });
        }
        
        return detections;
    }

    // ================================
    // CONTENT ANALYSIS
    // ================================
    
    analyzeContentBehavior(session, event) {
        const detections = [];
        
        if (event.type === 'solution_submission') {
            const code = event.code;
            
            // Code complexity analysis
            const complexity = this.analyzeCodeComplexity(code);
            if (complexity.suspicious) {
                detections.push({
                    type: 'suspicious_code_complexity',
                    severity: 'medium',
                    details: complexity,
                    timestamp: event.timestamp
                });
            }
            
            // Pattern matching for copied code
            const patterns = this.detectSuspiciousPatterns(code);
            detections.push(...patterns);
            
            // Code similarity analysis (if database of solutions exists)
            const similarity = this.checkCodeSimilarity(code);
            if (similarity.score > this.detectionRules.content.maxSimilarityThreshold) {
                detections.push({
                    type: 'high_code_similarity',
                    severity: 'critical',
                    details: similarity,
                    timestamp: event.timestamp
                });
            }
        }
        
        return detections;
    }

    // ================================
    // NETWORK BEHAVIOR ANALYSIS
    // ================================
    
    analyzeNetworkBehavior(session, event) {
        const detections = [];
        
        // This would integrate with network monitoring
        // For now, we'll simulate network analysis
        
        if (event.type === 'network_request') {
            detections.push({
                type: 'external_network_request',
                severity: 'high',
                details: { url: event.url, method: event.method },
                timestamp: event.timestamp
            });
        }
        
        return detections;
    }

    // ================================
    // HELPER METHODS
    // ================================
    
    calculateWPM(session) {
        const recentKeystrokes = session.events
            .filter(e => e.type === 'keystroke' && Date.now() - e.timestamp < 60000)
            .filter(e => e.key && e.key.length === 1);
        
        if (recentKeystrokes.length < 5) return 0;
        
        const timeSpan = recentKeystrokes[recentKeystrokes.length - 1].timestamp - recentKeystrokes[0].timestamp;
        const chars = recentKeystrokes.length;
        return Math.round((chars / 5) * (60000 / timeSpan));
    }
    
    calculateBurstWPM(session) {
        const recentKeystrokes = session.events
            .filter(e => e.type === 'keystroke' && Date.now() - e.timestamp < 5000)
            .filter(e => e.key && e.key.length === 1);
        
        if (recentKeystrokes.length < 3) return 0;
        
        const timeSpan = recentKeystrokes[recentKeystrokes.length - 1].timestamp - recentKeystrokes[0].timestamp;
        const chars = recentKeystrokes.length;
        return Math.round((chars / 5) * (60000 / timeSpan));
    }
    
    analyzeKeystrokePatterns(session) {
        const detections = [];
        const keystrokes = session.events.filter(e => e.type === 'keystroke');
        
        // Detect mechanical/robotic typing patterns
        const intervals = [];
        for (let i = 1; i < keystrokes.length; i++) {
            intervals.push(keystrokes[i].timestamp - keystrokes[i-1].timestamp);
        }
        
        if (intervals.length > 10) {
            const avgInterval = intervals.reduce((a, b) => a + b) / intervals.length;
            const variance = intervals.reduce((acc, val) => acc + Math.pow(val - avgInterval, 2)) / intervals.length;
            const stdDev = Math.sqrt(variance);
            
            // Extremely consistent timing suggests automation
            if (stdDev < 10 && avgInterval < 100) {
                detections.push({
                    type: 'robotic_typing_pattern',
                    severity: 'critical',
                    details: { stdDev, avgInterval },
                    timestamp: Date.now()
                });
            }
        }
        
        return detections;
    }
    
    analyzeFocusPatterns(session) {
        const focusEvents = session.events.filter(e => 
            e.type === 'focus_loss' || e.type === 'focus_gain' || e.type === 'tab_switch'
        );
        
        // Rapid switching pattern
        const recentEvents = focusEvents.filter(e => Date.now() - e.timestamp < 60000);
        
        return {
            suspicious: recentEvents.length > this.detectionRules.focus.suspiciousTabSwitchPattern,
            eventCount: recentEvents.length,
            pattern: 'rapid_switching'
        };
    }
    
    analyzeInactivityPatterns(session) {
        const keystrokes = session.events.filter(e => e.type === 'keystroke');
        if (keystrokes.length < 2) return { suspicious: false };
        
        const lastKeystroke = keystrokes[keystrokes.length - 1];
        const inactiveTime = Date.now() - lastKeystroke.timestamp;
        
        return {
            suspicious: inactiveTime > this.detectionRules.timing.maxInactivityTime,
            inactiveTime,
            threshold: this.detectionRules.timing.maxInactivityTime
        };
    }
    
    analyzeCodeComplexity(code) {
        const lines = code.split('\n').length;
        const functions = (code.match(/function\s+\w+/g) || []).length;
        const loops = (code.match(/for\s*\(|while\s*\(|forEach/g) || []).length;
        const conditions = (code.match(/if\s*\(|else|switch/g) || []).length;
        
        // Simple complexity scoring
        const complexityScore = functions * 2 + loops * 3 + conditions * 1.5;
        const expectedComplexity = Math.max(1, lines * 0.1);
        
        return {
            suspicious: complexityScore > expectedComplexity * 3,
            score: complexityScore,
            expected: expectedComplexity,
            details: { lines, functions, loops, conditions }
        };
    }
    
    detectSuspiciousPatterns(code) {
        const detections = [];
        
        // Check for suspicious patterns
        this.detectionRules.typing.suspiciousPatterns.forEach(pattern => {
            const matches = code.match(pattern);
            if (matches && matches.length > 0) {
                detections.push({
                    type: 'suspicious_code_pattern',
                    severity: 'medium',
                    details: { pattern: pattern.toString(), matches: matches.length },
                    timestamp: Date.now()
                });
            }
        });
        
        // Check for suspicious keywords
        this.detectionRules.content.suspiciousKeywords.forEach(keyword => {
            if (code.toLowerCase().includes(keyword)) {
                detections.push({
                    type: 'suspicious_keyword',
                    severity: 'high',
                    details: { keyword },
                    timestamp: Date.now()
                });
            }
        });
        
        return detections;
    }
    
    checkCodeSimilarity(code) {
        // Simple similarity check (in real implementation, compare with database)
        const commonSolutions = [
            'Math.max.apply(null, arr)',
            'arr.reduce((max, current) => current > max ? current : max)',
            'let max = arr[0]; for(let i = 1; i < arr.length; i++)'
        ];
        
        let maxSimilarity = 0;
        let similarTo = '';
        
        commonSolutions.forEach(solution => {
            const similarity = this.calculateStringSimilarity(code, solution);
            if (similarity > maxSimilarity) {
                maxSimilarity = similarity;
                similarTo = solution;
            }
        });
        
        return {
            score: maxSimilarity,
            similarTo,
            threshold: this.detectionRules.content.maxSimilarityThreshold
        };
    }
    
    calculateStringSimilarity(str1, str2) {
        const longer = str1.length > str2.length ? str1 : str2;
        const shorter = str1.length > str2.length ? str2 : str1;
        
        if (longer.length === 0) return 1.0;
        
        return (longer.length - this.editDistance(longer, shorter)) / longer.length;
    }
    
    editDistance(s1, s2) {
        s1 = s1.toLowerCase();
        s2 = s2.toLowerCase();
        
        const costs = [];
        for (let i = 0; i <= s1.length; i++) {
            let lastValue = i;
            for (let j = 0; j <= s2.length; j++) {
                if (i === 0) {
                    costs[j] = j;
                } else if (j > 0) {
                    let newValue = costs[j - 1];
                    if (s1.charAt(i - 1) !== s2.charAt(j - 1)) {
                        newValue = Math.min(Math.min(newValue, lastValue), costs[j]) + 1;
                    }
                    costs[j - 1] = lastValue;
                    lastValue = newValue;
                }
            }
            if (i > 0) costs[s2.length] = lastValue;
        }
        return costs[s2.length];
    }
    
    calculateRiskScore(session) {
        let score = 0;
        
        session.detections.forEach(detection => {
            switch (detection.severity) {
                case 'critical': score += 10; break;
                case 'high': score += 5; break;
                case 'medium': score += 2; break;
                case 'low': score += 1; break;
            }
        });
        
        return Math.min(score, 100); // Cap at 100
    }
    
    getRiskLevel(score) {
        if (score >= 20) return 'CRITICAL';
        if (score >= 10) return 'HIGH';
        if (score >= 5) return 'MEDIUM';
        return 'LOW';
    }
    
    checkAlertThresholds(session) {
        const criticalDetections = session.detections.filter(d => d.severity === 'critical').length;
        const highDetections = session.detections.filter(d => d.severity === 'high').length;
        
        if (criticalDetections >= 3) {
            this.triggerAlert(session, 'CRITICAL_THRESHOLD_EXCEEDED', {
                criticalDetections,
                riskScore: session.riskScore
            });
        }
    }
    
    triggerAlert(session, alertType, details) {
        const alert = {
            sessionId: session.sessionId,
            alertType,
            details,
            timestamp: Date.now()
        };
        
        console.log('🚨 SECURITY ALERT:', alert);
        
        // Here you would send to monitoring dashboard, email admins, etc.
        this.logAlert(alert);
    }
    
    async logAlert(alert) {
        const alertsFile = path.join(__dirname, 'alerts.json');
        
        try {
            let alerts = [];
            try {
                const data = await fs.readFile(alertsFile, 'utf8');
                alerts = JSON.parse(data);
            } catch (err) {
                // File doesn't exist, start with empty array
            }
            
            alerts.push(alert);
            await fs.writeFile(alertsFile, JSON.stringify(alerts, null, 2));
        } catch (error) {
            console.error('Failed to log alert:', error);
        }
    }
    
    getOrCreateSession(sessionId) {
        if (!this.sessions.has(sessionId)) {
            this.sessions.set(sessionId, {
                sessionId,
                startTime: Date.now(),
                events: [],
                detections: [],
                riskScore: 0,
                focusEvents: 0
            });
        }
        return this.sessions.get(sessionId);
    }
    
    // Get session report for admin dashboard
    getSessionReport(sessionId) {
        const session = this.sessions.get(sessionId);
        if (!session) return null;
        
        return {
            sessionId,
            duration: Date.now() - session.startTime,
            totalEvents: session.events.length,
            detections: session.detections,
            riskScore: session.riskScore,
            riskLevel: this.getRiskLevel(session.riskScore),
            summary: this.generateSessionSummary(session)
        };
    }
    
    generateSessionSummary(session) {
        const keystrokes = session.events.filter(e => e.type === 'keystroke').length;
        const focusLosses = session.events.filter(e => e.type === 'focus_loss').length;
        const pasteAttempts = session.events.filter(e => e.type === 'paste_attempt').length;
        
        const criticalDetections = session.detections.filter(d => d.severity === 'critical').length;
        const highDetections = session.detections.filter(d => d.severity === 'high').length;
        
        return {
            keystrokes,
            focusLosses,
            pasteAttempts,
            criticalDetections,
            highDetections,
            avgWPM: this.calculateWPM(session)
        };
    }
}

// ================================
// ML-BASED BEHAVIORAL ANALYSIS
// ================================

class BehavioralAnalysisModel {
    constructor() {
        this.patterns = new Map();
        this.anomalyThreshold = 0.7;
    }
    
    analyze(session) {
        const detections = [];
        
        // Analyze typing rhythm
        const rhythmAnalysis = this.analyzeTypingRhythm(session);
        if (rhythmAnalysis.anomalyScore > this.anomalyThreshold) {
            detections.push({
                type: 'abnormal_typing_rhythm',
                severity: 'medium',
                details: rhythmAnalysis,
                timestamp: Date.now()
            });
        }
        
        // Analyze behavioral consistency
        const consistencyAnalysis = this.analyzeBehavioralConsistency(session);
        if (consistencyAnalysis.anomalyScore > this.anomalyThreshold) {
            detections.push({
                type: 'behavioral_inconsistency',
                severity: 'medium',
                details: consistencyAnalysis,
                timestamp: Date.now()
            });
        }
        
        return detections;
    }
    
    analyzeTypingRhythm(session) {
        const keystrokes = session.events.filter(e => e.type === 'keystroke');
        if (keystrokes.length < 10) return { anomalyScore: 0 };
        
        const intervals = [];
        for (let i = 1; i < keystrokes.length; i++) {
            intervals.push(keystrokes[i].timestamp - keystrokes[i-1].timestamp);
        }
        
        const mean = intervals.reduce((a, b) => a + b) / intervals.length;
        const variance = intervals.reduce((acc, val) => acc + Math.pow(val - mean, 2)) / intervals.length;
        
        // Very low variance suggests mechanical typing
        const anomalyScore = variance < 100 ? 0.9 : 0.1;
        
        return {
            anomalyScore,
            mean,
            variance,
            intervalCount: intervals.length
        };
    }
    
    analyzeBehavioralConsistency(session) {
        // Analyze patterns in behavior over time
        const timeWindows = this.splitIntoTimeWindows(session.events, 60000); // 1-minute windows
        
        if (timeWindows.length < 2) return { anomalyScore: 0 };
        
        const wpmVariations = [];
        timeWindows.forEach(window => {
            const keystrokes = window.filter(e => e.type === 'keystroke' && e.key.length === 1);
            if (keystrokes.length > 5) {
                const timeSpan = keystrokes[keystrokes.length - 1].timestamp - keystrokes[0].timestamp;
                const wpm = (keystrokes.length / 5) * (60000 / timeSpan);
                wpmVariations.push(wpm);
            }
        });
        
        if (wpmVariations.length < 2) return { anomalyScore: 0 };
        
        const wpmVariance = this.calculateVariance(wpmVariations);
        const anomalyScore = wpmVariance > 1000 ? 0.8 : 0.1; // High variation is suspicious
        
        return {
            anomalyScore,
            wpmVariance,
            windowCount: timeWindows.length
        };
    }
    
    splitIntoTimeWindows(events, windowSize) {
        const windows = [];
        const startTime = events[0]?.timestamp || Date.now();
        
        for (let i = 0; i < events.length; i++) {
            const windowIndex = Math.floor((events[i].timestamp - startTime) / windowSize);
            if (!windows[windowIndex]) windows[windowIndex] = [];
            windows[windowIndex].push(events[i]);
        }
        
        return windows.filter(w => w && w.length > 0);
    }
    
    calculateVariance(values) {
        const mean = values.reduce((a, b) => a + b) / values.length;
        return values.reduce((acc, val) => acc + Math.pow(val - mean, 2)) / values.length;
    }
}

// ================================
// API ENDPOINTS
// ================================

const detectionEngine = new CheatDetectionEngine();

// Track exam events
app.post('/api/exam/track-event', async (req, res) => {
    try {
        const { sessionId, studentId, examId, event, userAgent, timestamp } = req.body;
        
        // Enhanced event data
        const enhancedEvent = {
            ...event,
            studentId,
            examId,
            userAgent,
            timestamp,
            ip: req.ip,
            headers: req.headers
        };
        
        // Run detection analysis
        const analysis = detectionEngine.analyzeEvent(sessionId, enhancedEvent);
        
        // Log to file for persistence
        await logEventToFile(sessionId, enhancedEvent, analysis);
        
        res.json({
            success: true,
            analysis: {
                detectionsFound: analysis.detections.length,
                riskScore: analysis.riskScore,
                alertLevel: analysis.alertLevel
            }
        });
        
    } catch (error) {
        console.error('Error tracking event:', error);
        res.status(500).json({ error: 'Failed to track event' });
    }
});

// Get session report
app.get('/api/exam/session/:sessionId', (req, res) => {
    try {
        const { sessionId } = req.params;
        const report = detectionEngine.getSessionReport(sessionId);
        
        if (!report) {
            return res.status(404).json({ error: 'Session not found' });
        }
        
        res.json(report);
    } catch (error) {
        console.error('Error getting session report:', error);
        res.status(500).json({ error: 'Failed to get session report' });
    }
});

// Get all active sessions
app.get('/api/exam/sessions', (req, res) => {
    try {
        const sessions = [];
        for (const [sessionId] of detectionEngine.sessions) {
            const report = detectionEngine.getSessionReport(sessionId);
            if (report) sessions.push(report);
        }
        
        res.json(sessions);
    } catch (error) {
        console.error('Error getting sessions:', error);
        res.status(500).json({ error: 'Failed to get sessions' });
    }
});

// Get alerts
app.get('/api/exam/alerts', async (req, res) => {
    try {
        const alertsFile = path.join(__dirname, 'alerts.json');
        
        try {
            const data = await fs.readFile(alertsFile, 'utf8');
            const alerts = JSON.parse(data);
            res.json(alerts);
        } catch (err) {
            res.json([]);
        }
    } catch (error) {
        console.error('Error getting alerts:', error);
        res.status(500).json({ error: 'Failed to get alerts' });
    }
});

// Admin dashboard endpoint
app.get('/api/admin/dashboard', (req, res) => {
    try {
        const dashboard = {
            activeSessions: detectionEngine.sessions.size,
            totalDetections: 0,
            highRiskSessions: 0,
            recentAlerts: []
        };
        
        for (const [sessionId, session] of detectionEngine.sessions) {
            dashboard.totalDetections += session.detections.length;
            if (session.riskScore >= 10) {
                dashboard.highRiskSessions++;
            }
        }
        
        res.json(dashboard);
    } catch (error) {
        console.error('Error getting dashboard:', error);
        res.status(500).json({ error: 'Failed to get dashboard data' });
    }
});

// ================================
// UTILITY FUNCTIONS
// ================================

async function logEventToFile(sessionId, event, analysis) {
    const logEntry = {
        sessionId,
        event,
        analysis,
        timestamp: Date.now()
    };
    
    const logFile = path.join(__dirname, 'exam_logs.json');
    
    try {
        let logs = [];
        try {
            const data = await fs.readFile(logFile, 'utf8');
            logs = JSON.parse(data);
        } catch (err) {
            // File doesn't exist, start with empty array
        }
        
        logs.push(logEntry);
        
        // Keep only last 10000 logs
        if (logs.length > 10000) {
            logs = logs.slice(-10000);
        }
        
        await fs.writeFile(logFile, JSON.stringify(logs, null, 2));
    } catch (error) {
        console.error('Failed to log event:', error);
    }
}

// ================================
// START SERVER
// ================================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`🚀 Advanced Cheating Detection Backend running on port ${PORT}`);
    console.log(`📊 Admin Dashboard: http://localhost:${PORT}/api/admin/dashboard`);
    console.log(`🔍 Detection Engine: ACTIVE`);
    console.log(`📝 Logging: exam_logs.json & alerts.json`);
});

// ================================
// EXPORT FOR TESTING
// ================================

module.exports = {
    app,
    CheatDetectionEngine,
    BehavioralAnalysisModel
};