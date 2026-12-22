/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.systemui.screencapture.record.camera.data.repository

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Region
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import android.util.Size
import android.view.Surface
import com.android.systemui.dagger.SysUISingleton
import com.android.systemui.dagger.qualifiers.Application
import com.android.systemui.screencapture.record.camera.data.model.StreamConfiguration
import com.android.systemui.screencapture.record.camera.shared.model.CameraState
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicInteger
import javax.inject.Inject
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

private const val TAG = "ScreenRecordCameraRepo"
private const val TARGET_MAX_DIMENSION = 960
private const val MAX_PREVIEW_DIMENSION = 1280
private const val MIN_PREVIEW_DIMENSION = 480
private const val TARGET_ASPECT_RATIO = 4f / 3f

@SysUISingleton
class ScreenRecordCameraRepositoryImpl
@Inject
constructor(@Application private val context: Context) : ScreenRecordCameraRepository {

    private val cameraManager: CameraManager? = context.getSystemService(CameraManager::class.java)
    private val lock = Any()
    private val streamGeneration = AtomicInteger(0)

    private var cameraThread: HandlerThread? = null
    private var cameraHandler: Handler? = null
    private var cameraExecutor: Executor? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null

    private val _errors = MutableSharedFlow<Int>(extraBufferCapacity = 4)
    override val errors: Flow<Int> = _errors.asSharedFlow()

    private val _state = MutableStateFlow(CameraState.Unavailable)
    override val state: StateFlow<CameraState> = _state.asStateFlow()

    private val _isConnected = MutableStateFlow(false)
    override val isConnected: StateFlow<Boolean> = _isConnected.asStateFlow()

    override val cameraSubjectBounds: StateFlow<Region?> = MutableStateFlow(null).asStateFlow()
    override val isBackgroundColorAvailable: StateFlow<Boolean> =
        MutableStateFlow(false).asStateFlow()

    override fun connect() {
        val hasFront = findFrontCameraId() != null
        _isConnected.value = hasFront
        _state.value = if (hasFront) CameraState.Stopped else CameraState.Unavailable
    }

    override fun disconnect() {
        streamGeneration.incrementAndGet()
        synchronized(lock) {
            closeSessionAndDeviceLocked()
            cameraThread?.quitSafely()
            cameraThread = null
            cameraHandler = null
            cameraExecutor = null
        }
        _isConnected.value = false
        _state.value = CameraState.Unavailable
    }

    override suspend fun startStream(surface: Surface, size: Size) {
        if (context.checkSelfPermission(Manifest.permission.CAMERA) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            Log.w(TAG, "CAMERA permission not granted for SystemUI")
            _state.value = CameraState.Unavailable
            return
        }
        if (!surface.isValid) {
            Log.w(TAG, "Cannot start camera stream: invalid surface")
            return
        }
        val manager = cameraManager ?: return
        val cameraId = findFrontCameraId() ?: run {
            _state.value = CameraState.Unavailable
            return
        }

        val generation = streamGeneration.incrementAndGet()
        val handler: Handler
        val executor: Executor
        synchronized(lock) {
            closeSessionAndDeviceLocked()
            ensureThreadLocked()
            handler = cameraHandler ?: return
            executor = cameraExecutor ?: return
        }

        _state.value = CameraState.Starting
        try {
            val characteristics = manager.getCameraCharacteristics(cameraId)
            val afModes =
                characteristics.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: IntArray(0)
            val supportsContinuousVideoAf =
                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO in afModes

            manager.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        if (generation != streamGeneration.get() || !surface.isValid) {
                            safeCloseDevice(camera)
                            return
                        }
                        synchronized(lock) {
                            if (generation != streamGeneration.get()) {
                                safeCloseDevice(camera)
                                return
                            }
                            cameraDevice = camera
                        }
                        createPreviewSession(
                            camera = camera,
                            surface = surface,
                            supportsContinuousVideoAf = supportsContinuousVideoAf,
                            generation = generation,
                            handler = handler,
                            executor = executor,
                        )
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        handleDeviceClosed(camera, generation, CameraState.Stopped)
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        Log.w(TAG, "CameraDevice error=$error")
                        _errors.tryEmit(error)
                        handleDeviceClosed(camera, generation, CameraState.Unavailable)
                    }
                },
                handler,
            )
        } catch (e: SecurityException) {
            Log.w(TAG, "SecurityException opening front camera", e)
            _state.value = CameraState.Unavailable
        } catch (e: CameraAccessException) {
            Log.w(TAG, "CameraAccessException opening front camera", e)
            _state.value = CameraState.Unavailable
        } catch (e: IllegalArgumentException) {
            Log.w(TAG, "IllegalArgumentException opening front camera", e)
            _state.value = CameraState.Unavailable
        }
    }

    override suspend fun stopStream() {
        streamGeneration.incrementAndGet()
        val hasDevice = synchronized(lock) { cameraDevice != null || captureSession != null }
        if (hasDevice) {
            _state.value = CameraState.Stopping
        }
        synchronized(lock) { closeSessionAndDeviceLocked() }
        _state.value = if (_isConnected.value) CameraState.Stopped else CameraState.Unavailable
    }

    override suspend fun prepareStream(
        displayUniqueId: String?,
        @Surface.Rotation displayRotation: Int,
    ): StreamConfiguration? {
        val manager = cameraManager ?: return null
        val cameraId = findFrontCameraId() ?: return null
        return try {
            val characteristics = manager.getCameraCharacteristics(cameraId)
            val streamMap =
                characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                    ?: return null
            val supportedSizes =
                streamMap.getOutputSizes(SurfaceTexture::class.java) ?: return null
            if (supportedSizes.isEmpty()) {
                return null
            }

            val cameraSize = chooseOptimalSize(supportedSizes)
            val sensorOrientation =
                characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 270
            val sensorRotated = sensorOrientation == 90 || sensorOrientation == 270
            val displayRotated =
                displayRotation == Surface.ROTATION_90 || displayRotation == Surface.ROTATION_270
            val swapDimensions = sensorRotated xor displayRotated
            val outputSize =
                if (swapDimensions) {
                    Size(cameraSize.height, cameraSize.width)
                } else {
                    cameraSize
                }
            StreamConfiguration(cameraStreamSize = cameraSize, outputStreamSize = outputSize)
        } catch (e: CameraAccessException) {
            Log.w(TAG, "CameraAccessException preparing camera stream", e)
            null
        } catch (e: SecurityException) {
            Log.w(TAG, "SecurityException preparing camera stream", e)
            null
        }
    }

    override suspend fun setBackgroundColor(color: Int) {}

    override suspend fun onTap() {}

    override suspend fun isCameraSupported(): Boolean = findFrontCameraId() != null

    override suspend fun isOnTapSupported(): Boolean = false

    override suspend fun isBackgroundColorSupported(): Boolean = false

    private fun createPreviewSession(
        camera: CameraDevice,
        surface: Surface,
        supportsContinuousVideoAf: Boolean,
        generation: Int,
        handler: Handler,
        executor: Executor,
    ) {
        try {
            val requestBuilder =
                camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                    addTarget(surface)
                    set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                    if (supportsContinuousVideoAf) {
                        set(
                            CaptureRequest.CONTROL_AF_MODE,
                            CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO,
                        )
                    }
                }

            val sessionConfig =
                SessionConfiguration(
                    SessionConfiguration.SESSION_REGULAR,
                    listOf(OutputConfiguration(surface)),
                    executor,
                    object : CameraCaptureSession.StateCallback() {
                        override fun onConfigured(session: CameraCaptureSession) {
                            if (generation != streamGeneration.get()) {
                                safeCloseSession(session)
                                safeCloseDevice(camera)
                                return
                            }
                            synchronized(lock) {
                                if (generation != streamGeneration.get()) {
                                    safeCloseSession(session)
                                    safeCloseDevice(camera)
                                    return
                                }
                                captureSession = session
                            }
                            try {
                                session.setRepeatingRequest(requestBuilder.build(), null, handler)
                                _state.value = CameraState.Started
                            } catch (e: CameraAccessException) {
                                Log.w(TAG, "Failed to start repeating preview request", e)
                                handleDeviceClosed(camera, generation, CameraState.Unavailable)
                            } catch (e: IllegalStateException) {
                                Log.w(TAG, "Session closed while starting preview", e)
                                handleDeviceClosed(camera, generation, CameraState.Stopped)
                            }
                        }

                        override fun onConfigureFailed(session: CameraCaptureSession) {
                            Log.w(TAG, "Camera capture session configuration failed")
                            safeCloseSession(session)
                            handleDeviceClosed(camera, generation, CameraState.Unavailable)
                        }
                    },
                )
            camera.createCaptureSession(sessionConfig)
        } catch (e: CameraAccessException) {
            Log.w(TAG, "CameraAccessException creating capture session", e)
            handleDeviceClosed(camera, generation, CameraState.Unavailable)
        } catch (e: IllegalStateException) {
            Log.w(TAG, "IllegalStateException creating capture session", e)
            handleDeviceClosed(camera, generation, CameraState.Stopped)
        }
    }

    private fun handleDeviceClosed(camera: CameraDevice, generation: Int, targetState: CameraState) {
        synchronized(lock) {
            if (cameraDevice === camera) {
                closeSessionAndDeviceLocked()
            } else {
                safeCloseDevice(camera)
            }
        }
        if (generation == streamGeneration.get()) {
            _state.value = targetState
        }
    }

    private fun findFrontCameraId(): String? {
        val manager = cameraManager ?: return null
        return try {
            manager.cameraIdList.firstOrNull { id ->
                val characteristics = manager.getCameraCharacteristics(id)
                characteristics.get(CameraCharacteristics.LENS_FACING) ==
                    CameraCharacteristics.LENS_FACING_FRONT
            }
        } catch (e: CameraAccessException) {
            Log.w(TAG, "CameraAccessException listing cameras", e)
            null
        } catch (e: SecurityException) {
            Log.w(TAG, "SecurityException listing cameras", e)
            null
        }
    }

    private fun chooseOptimalSize(sizes: Array<Size>): Size {
        val candidates =
            sizes.filter { size ->
                val maxDim = max(size.width, size.height)
                val minDim = min(size.width, size.height)
                maxDim <= MAX_PREVIEW_DIMENSION && minDim >= MIN_PREVIEW_DIMENSION
            }
        val pool = if (candidates.isNotEmpty()) candidates else sizes.toList()
        return pool.minWithOrNull(
            compareBy<Size>(
                { size ->
                    val maxDim = max(size.width, size.height).toFloat()
                    val minDim = min(size.width, size.height).toFloat()
                    abs((maxDim / minDim) - TARGET_ASPECT_RATIO)
                },
                { size -> abs(max(size.width, size.height) - TARGET_MAX_DIMENSION) },
            )
        ) ?: sizes.first()
    }

    private fun ensureThreadLocked() {
        if (cameraThread?.isAlive == true && cameraHandler != null && cameraExecutor != null) {
            return
        }
        val thread = HandlerThread("ScreenRecordCamera").apply { start() }
        val handler = Handler(thread.looper)
        cameraThread = thread
        cameraHandler = handler
        cameraExecutor = Executor { command -> handler.post(command) }
    }

    private fun closeSessionAndDeviceLocked() {
        captureSession?.let { safeCloseSession(it) }
        captureSession = null
        cameraDevice?.let { safeCloseDevice(it) }
        cameraDevice = null
    }

    private fun safeCloseSession(session: CameraCaptureSession) {
        try {
            session.stopRepeating()
        } catch (_: Exception) {}
        try {
            session.close()
        } catch (_: Exception) {}
    }

    private fun safeCloseDevice(device: CameraDevice) {
        try {
            device.close()
        } catch (_: Exception) {}
    }
}
