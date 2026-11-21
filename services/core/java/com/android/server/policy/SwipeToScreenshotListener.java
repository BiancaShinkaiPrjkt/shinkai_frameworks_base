/*
 * Copyright (C) 2019 The PixelExperience Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.server.policy;

import android.content.Context;
import android.hardware.display.DisplayManager;
import android.hardware.input.InputManager;
import android.os.Handler;
import android.os.SystemProperties;
import android.util.DisplayMetrics;
import android.util.Slog;
import android.view.Display;
import android.view.DisplayInfo;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.InputEventReceiver;
import android.view.InputMonitor;
import android.view.MotionEvent;

/** Tracks the three-finger screenshot gesture on the default display. */
final class SwipeToScreenshotListener implements DisplayManager.DisplayListener {
    private static final String TAG = "SwipeToScreenshotListener";
    private static final int FINGER_COUNT = 3;
    private static final long START_TIMEOUT_MS = 500;
    private static final float SWIPE_DISTANCE_DP = 50f;
    private static final float MAX_VERTICAL_SPACING_DP = 150f;

    private final Context mContext;
    private final Handler mHandler;
    private final Runnable mTakeScreenshot;
    private final DisplayInfo mDisplayInfo = new DisplayInfo();
    private final int[] mPointerIds = new int[FINGER_COUNT];
    private final float[] mInitialY = new float[FINGER_COUNT];

    // Accessed on the policy handler, which also owns the input receiver.
    private DisplayManager mDisplayManager;
    private InputMonitor mMonitor;
    private InputEventReceiver mReceiver;
    private boolean mEnabled;
    private boolean mBootCompleted;
    private boolean mCanStart;
    private boolean mTracking;
    private int mWidth;
    private int mHeight;
    private int mRotation;
    private float mDensity;
    private float mThreshold;

    SwipeToScreenshotListener(Context context, Handler handler, Runnable takeScreenshot) {
        mContext = context;
        mHandler = handler;
        mTakeScreenshot = takeScreenshot;
    }

    void start() {
        mHandler.post(() -> {
            if (mDisplayManager != null) {
                return;
            }
            mDisplayManager = mContext.getSystemService(DisplayManager.class);
            mDisplayManager.registerDisplayListener(this, mHandler);
            updateMonitor();
        });
    }

    void setEnabled(boolean enabled) {
        mHandler.post(() -> {
            if (mEnabled != enabled) {
                mEnabled = enabled;
                updateMonitor();
            }
        });
    }

    void onUserSwitched() {
        mHandler.post(this::resetGesture);
    }

    @Override
    public void onDisplayAdded(int displayId) {
        onDisplayChanged(displayId);
    }

    @Override
    public void onDisplayChanged(int displayId) {
        if (displayId == Display.DEFAULT_DISPLAY) {
            updateMonitor();
        }
    }

    @Override
    public void onDisplayRemoved(int displayId) {
        if (displayId == Display.DEFAULT_DISPLAY) {
            stopMonitoring();
        }
    }

    @SuppressWarnings("deprecation")
    private void updateMonitor() {
        if (!mEnabled || mDisplayManager == null) {
            stopMonitoring();
            return;
        }

        final Display display = mDisplayManager.getDisplay(Display.DEFAULT_DISPLAY);
        if (display == null || !display.getDisplayInfo(mDisplayInfo)
                || mDisplayInfo.state != Display.STATE_ON) {
            stopMonitoring();
            return;
        }

        final float density = mDisplayInfo.logicalDensityDpi * DisplayMetrics.DENSITY_DEFAULT_SCALE;
        if (mWidth != mDisplayInfo.logicalWidth || mHeight != mDisplayInfo.logicalHeight
                || mRotation != mDisplayInfo.rotation || mDensity != density) {
            resetGesture();
            mWidth = mDisplayInfo.logicalWidth;
            mHeight = mDisplayInfo.logicalHeight;
            mRotation = mDisplayInfo.rotation;
            mDensity = density;
            mThreshold = SWIPE_DISTANCE_DP * mDensity * FINGER_COUNT;
        }

        if (mMonitor == null) {
            try {
                mMonitor = mContext.getSystemService(InputManager.class)
                        .monitorGestureInput(TAG, Display.DEFAULT_DISPLAY);
                mReceiver = new InputEventReceiver(mMonitor.getInputChannel(), mHandler.getLooper()) {
                    @Override
                    public void onInputEvent(InputEvent event) {
                        boolean handled = false;
                        try {
                            if (event instanceof MotionEvent motion
                                    && motion.isFromSource(InputDevice.SOURCE_TOUCHSCREEN)) {
                                handled = onTouchEvent(motion);
                            }
                        } finally {
                            finishInputEvent(event, handled);
                        }
                    }
                };
            } catch (IllegalArgumentException | IllegalStateException e) {
                stopMonitoring();
                Slog.w(TAG, "Unable to monitor the default display", e);
            }
        }
    }

    @SuppressWarnings("deprecation")
    private void stopMonitoring() {
        resetGesture();
        if (mReceiver != null) {
            mReceiver.dispose();
            mReceiver = null;
        }
        if (mMonitor != null) {
            mMonitor.dispose();
            mMonitor = null;
        }
    }

    @SuppressWarnings("deprecation")
    private boolean onTouchEvent(MotionEvent event) {
        if (!mBootCompleted) {
            mBootCompleted = SystemProperties.getBoolean("sys.boot_completed", false);
            if (!mBootCompleted) {
                return false;
            }
        }

        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                resetGesture();
                mCanStart = true;
                break;
            case MotionEvent.ACTION_POINTER_DOWN:
                if (mCanStart && event.getPointerCount() == FINGER_COUNT) {
                    mCanStart = false;
                    mTracking = canStartGesture(event);
                    if (mTracking) {
                        for (int i = 0; i < FINGER_COUNT; i++) {
                            mPointerIds[i] = event.getPointerId(i);
                            mInitialY[i] = event.getY(i);
                        }
                    }
                } else if (event.getPointerCount() > FINGER_COUNT) {
                    resetGesture();
                }
                break;
            case MotionEvent.ACTION_POINTER_UP:
                mTracking = false;
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                resetGesture();
                break;
            case MotionEvent.ACTION_MOVE:
                if (!mTracking || event.getPointerCount() != FINGER_COUNT) {
                    break;
                }
                float distance = 0;
                for (int i = 0; i < FINGER_COUNT; i++) {
                    final int index = event.findPointerIndex(mPointerIds[i]);
                    if (index < 0) {
                        resetGesture();
                        return false;
                    }
                    distance += event.getY(index) - mInitialY[i];
                }
                if (distance >= mThreshold) {
                    resetGesture();
                    mMonitor.pilferPointers();
                    mTakeScreenshot.run();
                    return true;
                }
                break;
        }
        return false;
    }

    private void resetGesture() {
        mCanStart = false;
        mTracking = false;
    }

    private boolean canStartGesture(MotionEvent event) {
        if (event.getEventTime() - event.getDownTime() > START_TIMEOUT_MS) {
            return false;
        }

        final float bottomLimit = mHeight - SWIPE_DISTANCE_DP * mDensity;
        float minX = Float.POSITIVE_INFINITY;
        float maxX = Float.NEGATIVE_INFINITY;
        float minY = Float.POSITIVE_INFINITY;
        float maxY = Float.NEGATIVE_INFINITY;
        for (int i = 0; i < FINGER_COUNT; i++) {
            final float x = event.getX(i);
            final float y = event.getY(i);
            if (y > bottomLimit) {
                return false;
            }
            minX = Math.min(minX, x);
            maxX = Math.max(maxX, x);
            minY = Math.min(minY, y);
            maxY = Math.max(maxY, y);
        }
        return maxY - minY <= MAX_VERTICAL_SPACING_DP * mDensity
                && maxX - minX <= Math.min(mWidth, mHeight);
    }
}
