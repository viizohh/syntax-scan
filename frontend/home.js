'use strict';

console.log('[HOME.JS] Script loaded');

/**
 * Make windows draggable
 */
function makeDraggable(windowElement) {
    const titlebar = windowElement.querySelector('.titlebar');
    if (!titlebar) return;

    let isDragging = false;
    let currentX;
    let currentY;
    let initialX;
    let initialY;

    titlebar.style.cursor = 'move';

    titlebar.addEventListener('mousedown', (e) => {
        // Don't drag if clicking window controls
        if (e.target.classList.contains('window-control')) return;

        isDragging = true;

        const rect = windowElement.getBoundingClientRect();
        initialX = e.clientX - rect.left;
        initialY = e.clientY - rect.top;

        windowElement.style.position = 'absolute';
        windowElement.style.zIndex = '1000';
    });

    document.addEventListener('mousemove', (e) => {
        if (!isDragging) return;

        e.preventDefault();

        currentX = e.clientX - initialX;
        currentY = e.clientY - initialY;

        windowElement.style.left = currentX + 'px';
        windowElement.style.top = currentY + 'px';
    });

    document.addEventListener('mouseup', () => {
        if (isDragging) {
            isDragging = false;
            // Save position to localStorage
            const windowClasses = windowElement.className.split(' ');
            const windowId = windowClasses.find(c => c.includes('-window')) || windowElement.className;
            if (windowId) {
                localStorage.setItem(`window-pos-${windowId}`, JSON.stringify({
                    left: windowElement.style.left,
                    top: windowElement.style.top
                }));
            }
        }
    });

    // Restore saved position
    const windowClasses = windowElement.className.split(' ');
    const windowId = windowClasses.find(c => c.includes('-window')) || windowElement.className;
    if (windowId) {
        const savedPos = localStorage.getItem(`window-pos-${windowId}`);
        if (savedPos) {
            const pos = JSON.parse(savedPos);
            windowElement.style.left = pos.left;
            windowElement.style.top = pos.top;
        }
    }
}

/**
 * Initialize draggable windows
 */
function initializeHome() {
    console.log('[HOME.JS] Initializing home page');

    // Make all windows draggable
    document.querySelectorAll('.window').forEach(windowElement => {
        makeDraggable(windowElement);
    });

    console.log('[HOME.JS] Windows made draggable');
}

// Call immediately if DOM ready, otherwise wait
if (document.readyState === 'loading') {
    console.log('[HOME.JS] DOM still loading, waiting for DOMContentLoaded');
    document.addEventListener('DOMContentLoaded', initializeHome);
} else {
    console.log('[HOME.JS] DOM already ready, initializing immediately');
    initializeHome();
}
