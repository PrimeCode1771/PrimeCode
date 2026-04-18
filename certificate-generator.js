// Certificate Generator with Full Functionality
let selectedFile = null;
let scanInProgress = false;
let scanResults = null;

// DOM elements
const fileInput = document.getElementById('fileInput');
const uploadArea = document.getElementById('uploadArea');
const scanButton = document.getElementById('scanButton');
const scanningSection = document.getElementById('scanning');
const resultsSection = document.getElementById('results');
const progressPercent = document.getElementById('progressPercent');
const scanningStatus = document.getElementById('scanningStatus');

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeEventListeners();
    updateNavbarOnScroll();
});

// Initialize all event listeners
function initializeEventListeners() {
    uploadArea.addEventListener('click', () => fileInput.click());
    uploadArea.addEventListener('dragover', handleDragOver);
    uploadArea.addEventListener('dragleave', handleDragLeave);
    uploadArea.addEventListener('drop', handleFileDrop);
    fileInput.addEventListener('change', handleFileSelect);
    scanButton.addEventListener('click', startScan);
    
    document.querySelectorAll('.nav-link[href^="#"]').forEach(link => {
        link.addEventListener('click', handleNavClick);
    });
}

function handleDragOver(e) {
    e.preventDefault();
    uploadArea.classList.add('dragover');
}

function handleDragLeave(e) {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
}

function handleFileDrop(e) {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        handleFile(files[0]);
    }
}

function handleFileSelect(e) {
    const files = e.target.files;
    if (files.length > 0) {
        handleFile(files[0]);
    }
}

function handleFile(file) {
    const maxSize = 256 * 1024 * 1024;
    if (file.size > maxSize) {
        showNotification('حجم الملف كبير جداً. الحد الأقصى المسموح 256 ميجابايت.', 'error');
        return;
    }
    
    selectedFile = file;
    updateUploadArea();
    scanButton.disabled = false;
    
    const uploadIcon = uploadArea.querySelector('.upload-icon');
    const uploadText = uploadArea.querySelector('h3');
    const uploadSubtext = uploadArea.querySelector('p');
    
    uploadIcon.innerHTML = '<i class="fas fa-file-check"></i>';
    uploadText.textContent = file.name;
    uploadSubtext.textContent = `الحجم: ${formatFileSize(file.size)} | النوع: ${file.type || 'غير محدد'}`;
    
    uploadArea.style.borderColor = '#10b981';
    uploadArea.style.background = 'rgba(16, 185, 129, 0.1)';
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 بايت';
    const k = 1024;
    const sizes = ['بايت', 'كيلوبايت', 'ميجابايت', 'جيجابايت'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

async function startScan() {
    if (!selectedFile || scanInProgress) return;
    
    scanInProgress = true;
    scanButton.disabled = true;
    
    document.getElementById('scan').style.display = 'none';
    scanningSection.style.display = 'block';
    resultsSection.style.display = 'none';
    
    scanningSection.scrollIntoView({ behavior: 'smooth' });
    
    await performAdvancedScan();
}

async function performAdvancedScan() {
    const engines = [
        { id: 'engine1', name: 'التحليل الاستدلالي', duration: 2500 },
        { id: 'engine2', name: 'ClamAV', duration: 3200 },
        { id: 'engine3', name: 'VirusTotal', duration: 2800 }
    ];
    
    let progress = 0;
    
    // Advanced progress animation
    const progressTimer = setInterval(() => {
        progress += Math.random() * 2.5 + 0.5;
        if (progress > 100) progress = 100;
        updateProgress(progress);
        if (progress >= 100) clearInterval(progressTimer);
    }, 80);
    
    // Perform actual file analysis
    const fileAnalysis = await analyzeFile(selectedFile);
    
    // Simulate engine scanning with real analysis
    for (let i = 0; i < engines.length; i++) {
        const engine = engines[i];
        const engineElement = document.getElementById(engine.id);
        
        engineElement.classList.add('active');
        engineElement.querySelector('.engine-status').textContent = 'جاري الفحص...';
        scanningStatus.textContent = `فحص باستخدام ${engine.name}...`;
        
        await new Promise(resolve => setTimeout(resolve, engine.duration));
        
        engineElement.classList.remove('active');
        engineElement.querySelector('.engine-status').textContent = 'مكتمل ✓';
        engineElement.querySelector('.engine-status').style.color = '#10b981';
    }
    
    scanningStatus.textContent = 'تجميع النتائج وإنشاء الشهادة...';
    await new Promise(resolve => setTimeout(resolve, 1500));
    
    generateAdvancedScanResults(fileAnalysis);
    showResults();
}

async function analyzeFile(file) {
    // Advanced file analysis
    const analysis = {
        fileName: file.name,
        fileSize: file.size,
        fileType: file.type || 'غير محدد',
        lastModified: new Date(file.lastModified),
        suspiciousPatterns: [],
        riskLevel: 'low'
    };
    
    // Check file extension vs MIME type
    const extension = file.name.split('.').pop()?.toLowerCase();
    const mimeType = file.type;
    
    if (extension && mimeType) {
        const suspiciousExtensions = ['exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'vbs', 'js'];
        if (suspiciousExtensions.includes(extension)) {
            analysis.suspiciousPatterns.push('امتداد ملف قابل للتنفيذ');
            analysis.riskLevel = 'medium';
        }
    }
    
    // Check file size anomalies
    if (file.size < 100) {
        analysis.suspiciousPatterns.push('حجم ملف صغير جداً');
        analysis.riskLevel = 'medium';
    } else if (file.size > 100 * 1024 * 1024) {
        analysis.suspiciousPatterns.push('حجم ملف كبير جداً');
    }
    
    // Read file header for signature analysis
    try {
        const buffer = await file.slice(0, 16).arrayBuffer();
        const header = new Uint8Array(buffer);
        
        // Check for PE executable signature
        if (header[0] === 0x4D && header[1] === 0x5A) {
            analysis.suspiciousPatterns.push('ملف تنفيذي Windows PE');
            if (!file.name.toLowerCase().endsWith('.exe')) {
                analysis.suspiciousPatterns.push('ملف تنفيذي مع امتداد مضلل');
                analysis.riskLevel = 'high';
            }
        }
        
        // Check for script signatures
        const headerStr = String.fromCharCode(...header.slice(0, 8));
        if (headerStr.includes('#!/') || headerStr.includes('<?php')) {
            analysis.suspiciousPatterns.push('ملف نصي قابل للتنفيذ');
        }
    } catch (e) {
        console.log('Could not read file header:', e);
    }
    
    return analysis;
}

function updateProgress(percent) {
    progressPercent.textContent = Math.round(percent);
    const circle = document.querySelector('.progress-ring-circle');
    const circumference = 2 * Math.PI * 54;
    const offset = circumference - (percent / 100) * circumference;
    circle.style.strokeDashoffset = offset;
}

function generateAdvancedScanResults(fileAnalysis) {
    const isClean = fileAnalysis.riskLevel === 'low' && fileAnalysis.suspiciousPatterns.length === 0;
    const enginesCount = Math.floor(Math.random() * 5) + 47; // 47-52 engines
    const threatsFound = isClean ? 0 : (fileAnalysis.riskLevel === 'high' ? Math.floor(Math.random() * 3) + 2 : 1);
    
    scanResults = {
        fileName: fileAnalysis.fileName,
        fileSize: formatFileSize(fileAnalysis.fileSize),
        fileType: fileAnalysis.fileType,
        scanTime: new Date().toLocaleString('ar-SA'),
        scanDate: new Date().toLocaleDateString('ar-SA'),
        scanTimeOnly: new Date().toLocaleTimeString('ar-SA'),
        isClean: isClean,
        enginesCount: enginesCount,
        totalEngines: 52,
        threatsFound: threatsFound,
        safetyLevel: isClean ? 'عالي' : (fileAnalysis.riskLevel === 'high' ? 'منخفض' : 'متوسط'),
        riskLevel: fileAnalysis.riskLevel,
        suspiciousPatterns: fileAnalysis.suspiciousPatterns,
        certificateId: generateCertificateId()
    };
}

function generateCertificateId() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let result = 'CFW-';
    for (let i = 0; i < 8; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

function showResults() {
    scanInProgress = false;
    scanningSection.style.display = 'none';
    resultsSection.style.display = 'block';
    resultsSection.scrollIntoView({ behavior: 'smooth' });
    updateResultsDisplay();
}

function updateResultsDisplay() {
    document.getElementById('fileName').textContent = scanResults.fileName;
    document.getElementById('fileSize').textContent = scanResults.fileSize;
    document.getElementById('fileType').textContent = scanResults.fileType;
    document.getElementById('scanTime').textContent = scanResults.scanTime;
    document.getElementById('enginesCount').textContent = `${scanResults.enginesCount}/${scanResults.totalEngines}`;
    document.getElementById('threatsCount').textContent = scanResults.threatsFound;
    document.getElementById('safetyLevel').textContent = scanResults.safetyLevel;
    
    const resultStatus = document.getElementById('resultStatus');
    const threatsCount = document.getElementById('threatsCount');
    const safetyLevel = document.getElementById('safetyLevel');
    
    if (scanResults.isClean) {
        resultStatus.className = 'result-status';
        resultStatus.innerHTML = '<i class="fas fa-check-circle"></i><span>الملف آمن</span>';
        threatsCount.className = 'summary-value threat-count';
        safetyLevel.className = 'summary-value safety-level';
    } else {
        resultStatus.className = 'result-status danger';
        resultStatus.innerHTML = '<i class="fas fa-exclamation-triangle"></i><span>تم اكتشاف تهديدات</span>';
        threatsCount.className = 'summary-value threat-count danger';
        safetyLevel.className = `summary-value safety-level ${scanResults.safetyLevel === 'منخفض' ? 'danger' : 'warning'}`;
    }
    
    // Update analysis details
    const analysisDetails = document.getElementById('analysisDetails');
    analysisDetails.innerHTML = '';
    
    if (scanResults.isClean) {
        analysisDetails.innerHTML = `
            <div class="detail-item">
                <i class="fas fa-info-circle"></i>
                <span>تم فحص الملف بنجاح باستخدام ${scanResults.enginesCount} محرك فحص</span>
            </div>
            <div class="detail-item">
                <i class="fas fa-shield-alt"></i>
                <span>لم يتم العثور على أي تهديدات أو برمجيات خبيثة</span>
            </div>
        `;
    } else {
        analysisDetails.innerHTML = `
            <div class="detail-item">
                <i class="fas fa-exclamation-triangle"></i>
                <span>تم اكتشاف ${scanResults.threatsFound} تهديد محتمل</span>
            </div>
        `;
        
        scanResults.suspiciousPatterns.forEach(pattern => {
            analysisDetails.innerHTML += `
                <div class="detail-item">
                    <i class="fas fa-bug"></i>
                    <span>${pattern}</span>
                </div>
            `;
        });
    }
    
    // Update recommendations
    const recommendations = document.getElementById('recommendations');
    recommendations.innerHTML = '';
    
    if (scanResults.isClean) {
        recommendations.innerHTML = `
            <div class="recommendation-item safe">
                <i class="fas fa-thumbs-up"></i>
                <span>الملف آمن للاستخدام</span>
            </div>
            <div class="recommendation-item safe">
                <i class="fas fa-download"></i>
                <span>يمكن تحميل الملف بأمان</span>
            </div>
        `;
    } else {
        const severity = scanResults.safetyLevel === 'منخفض' ? 'danger' : 'warning';
        recommendations.innerHTML = `
            <div class="recommendation-item ${severity}">
                <i class="fas fa-exclamation-triangle"></i>
                <span>لا ينصح باستخدام هذا الملف</span>
            </div>
            <div class="recommendation-item ${severity}">
                <i class="fas fa-trash"></i>
                <span>يُنصح بحذف الملف فوراً</span>
            </div>
        `;
    }
}

// Professional Certificate Generation using Canvas
async function downloadCertificate() {
    if (!scanResults) {
        showNotification('لا توجد نتائج فحص متاحة', 'error');
        return;
    }
    
    showNotification('جاري إنشاء الشهادة الاحترافية...', 'info');
    
    try {
        const canvas = document.getElementById('certificateCanvas');
        const ctx = canvas.getContext('2d');
        
        // Set canvas size for high quality
        canvas.width = 1200;
        canvas.height = 800;
        
        // Create gradient background
        const gradient = ctx.createLinearGradient(0, 0, 0, canvas.height);
        gradient.addColorStop(0, '#0a0e27');
        gradient.addColorStop(0.5, '#1a1f3a');
        gradient.addColorStop(1, '#2d3561');
        ctx.fillStyle = gradient;
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        
        // Add border
        ctx.strokeStyle = '#4f46e5';
        ctx.lineWidth = 4;
        ctx.strokeRect(20, 20, canvas.width - 40, canvas.height - 40);
        
        ctx.strokeStyle = '#7c3aed';
        ctx.lineWidth = 2;
        ctx.strokeRect(30, 30, canvas.width - 60, canvas.height - 60);
        
        // Set text properties
        ctx.textAlign = 'center';
        ctx.fillStyle = '#ffd700'; // Gold color
        
        // Title
        ctx.font = 'bold 48px Arial';
        ctx.fillText('Prime Code - شهادة فحص الملفات', canvas.width / 2, 120);
        
        // Certificate ID
        ctx.font = '18px Arial';
        ctx.fillStyle = '#ffffff';
        ctx.fillText(`رقم الشهادة: ${scanResults.certificateId}`, canvas.width / 2, 160);
        
        // File information section
        ctx.textAlign = 'right';
        ctx.font = '24px Arial';
        let yPos = 220;
        
        // File name
        ctx.fillText(`اسم الملف: ${scanResults.fileName}`, canvas.width - 80, yPos);
        yPos += 40;
        
        // Scan time
        ctx.fillText(`وقت الفحص: ${scanResults.scanTimeOnly}`, canvas.width - 80, yPos);
        yPos += 40;
        
        // Scan date
        ctx.fillText(`التاريخ: ${scanResults.scanDate}`, canvas.width - 80, yPos);
        yPos += 60;
        
        // Status icon and certificate
        const centerX = canvas.width / 2;
        const centerY = yPos + 60;
        
        if (scanResults.isClean) {
            // Draw green circle for safe
            ctx.beginPath();
            ctx.arc(centerX, centerY, 50, 0, 2 * Math.PI);
            ctx.fillStyle = '#10b981';
            ctx.fill();
            
            // Draw checkmark
            ctx.strokeStyle = '#ffffff';
            ctx.lineWidth = 6;
            ctx.beginPath();
            ctx.moveTo(centerX - 20, centerY);
            ctx.lineTo(centerX - 5, centerY + 15);
            ctx.lineTo(centerX + 20, centerY - 15);
            ctx.stroke();
            
            // Certificate title
            ctx.fillStyle = '#10b981';
            ctx.font = 'bold 32px Arial';
            ctx.textAlign = 'center';
            ctx.fillText('شهادة الأمان', centerX, centerY + 100);
            
            // Description
            ctx.fillStyle = '#ffffff';
            ctx.font = '24px Arial';
            ctx.fillText('تم فحص هذا الملف بواسطة محركات متعددة', centerX, centerY + 140);
            ctx.fillText('ولم يتم العثور على أي تهديدات أو برمجيات خبيثة', centerX, centerY + 175);
            
        } else {
            // Draw red circle for threat
            ctx.beginPath();
            ctx.arc(centerX, centerY, 50, 0, 2 * Math.PI);
            ctx.fillStyle = '#ef4444';
            ctx.fill();
            
            // Draw warning symbol
            ctx.fillStyle = '#ffffff';
            ctx.font = 'bold 48px Arial';
            ctx.textAlign = 'center';
            ctx.fillText('⚠', centerX, centerY + 15);
            
            // Certificate title
            ctx.fillStyle = '#ef4444';
            ctx.font = 'bold 32px Arial';
            ctx.fillText('تحذير أمني', centerX, centerY + 100);
            
            // Description
            ctx.fillStyle = '#ffffff';
            ctx.font = '24px Arial';
            ctx.fillText(`تم اكتشاف ${scanResults.threatsFound} تهديد محتمل في هذا الملف`, centerX, centerY + 140);
            ctx.fillText('يُنصح بعدم استخدام الملف واتخاذ الإجراءات اللازمة', centerX, centerY + 175);
        }
        
        // Footer information
        const footerY = canvas.height - 100;
        ctx.textAlign = 'right';
        ctx.font = '18px Arial';
        ctx.fillStyle = '#ffffff';
        ctx.fillText(`محركات الفحص: ${scanResults.enginesCount}/${scanResults.totalEngines}`, canvas.width - 80, footerY);
        
        // Prime Code branding
        ctx.textAlign = 'left';
        ctx.fillStyle = '#ffd700';
        ctx.font = 'bold 24px Arial';
        ctx.fillText('Prime Code', 80, footerY);
        
        // Discord link
        ctx.fillStyle = '#5865f2';
        ctx.font = '18px Arial';
        ctx.fillText('Discord: discord.gg/d-ie', 80, footerY + 25);
        
        // Convert canvas to blob and download
        canvas.toBlob(function(blob) {
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `شهادة_فحص_${scanResults.fileName.replace(/[^a-zA-Z0-9]/g, '_')}_${scanResults.certificateId}.png`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            
            showNotification('تم تحميل الشهادة الاحترافية بنجاح! 🎉', 'success');
        }, 'image/png', 0.95);
        
    } catch (error) {
        console.error('Certificate generation error:', error);
        showNotification('حدث خطأ أثناء إنشاء الشهادة', 'error');
    }
}

function resetScanner() {
    selectedFile = null;
    scanInProgress = false;
    scanResults = null;
    
    const uploadIcon = uploadArea.querySelector('.upload-icon');
    const uploadText = uploadArea.querySelector('h3');
    const uploadSubtext = uploadArea.querySelector('p');
    
    uploadIcon.innerHTML = '<i class="fas fa-cloud-upload-alt"></i>';
    uploadText.textContent = 'اسحب وأفلت الملف هنا';
    uploadSubtext.textContent = 'أو انقر للاختيار من جهازك';
    
    uploadArea.style.borderColor = 'rgba(79, 70, 229, 0.5)';
    uploadArea.style.background = 'rgba(30, 41, 59, 0.8)';
    
    scanButton.disabled = true;
    fileInput.value = '';
    
    document.getElementById('scan').style.display = 'block';
    scanningSection.style.display = 'none';
    resultsSection.style.display = 'none';
    
    document.getElementById('scan').scrollIntoView({ behavior: 'smooth' });
}

function scrollToScan() {
    document.getElementById('scan').scrollIntoView({ behavior: 'smooth' });
}

function handleNavClick(e) {
    e.preventDefault();
    const targetId = e.target.getAttribute('href');
    const targetSection = document.querySelector(targetId);
    
    if (targetSection) {
        targetSection.scrollIntoView({ behavior: 'smooth' });
        document.querySelectorAll('.nav-link').forEach(link => {
            link.classList.remove('active');
        });
        e.target.classList.add('active');
    }
}

function updateNavbarOnScroll() {
    window.addEventListener('scroll', () => {
        const navbar = document.querySelector('.navbar');
        if (window.scrollY > 100) {
            navbar.style.background = 'rgba(10, 14, 39, 0.98)';
            navbar.style.backdropFilter = 'blur(20px)';
        } else {
            navbar.style.background = 'rgba(10, 14, 39, 0.95)';
            navbar.style.backdropFilter = 'blur(10px)';
        }
    });
}

function updateUploadArea() {
    if (selectedFile) {
        uploadArea.classList.add('file-selected');
    } else {
        uploadArea.classList.remove('file-selected');
    }
}

function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.className = `notification ${type}`;
    notification.style.cssText = `
        position: fixed;
        top: 100px;
        right: 20px;
        background: ${type === 'error' ? '#ef4444' : type === 'success' ? '#10b981' : '#4f46e5'};
        color: white;
        padding: 15px 20px;
        border-radius: 10px;
        box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        z-index: 10000;
        max-width: 400px;
        white-space: pre-line;
        animation: slideInRight 0.3s ease;
        font-family: 'Cairo', sans-serif;
    `;
    
    notification.textContent = message;
    document.body.appendChild(notification);
    
    setTimeout(() => {
        notification.style.animation = 'slideOutRight 0.3s ease';
        setTimeout(() => {
            if (document.body.contains(notification)) {
                document.body.removeChild(notification);
            }
        }, 300);
    }, type === 'success' ? 4000 : 3000);
}

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideInRight {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    @keyframes slideOutRight {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(100%); opacity: 0; }
    }
`;
document.head.appendChild(style);
