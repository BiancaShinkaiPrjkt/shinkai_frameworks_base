/*
 * Copyright (C) 2021 Chaldeaprjkt
 * Copyright (C) 2022-2024 crDroid Android Project
 * Copyright (C) 2025 AxionAOSP Project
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
 * limitations under the License
 */

package com.android.systemui.statusbar.policy

import android.app.ActivityTaskManager
import android.app.TaskStackListener
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import android.os.RemoteException
import android.os.UserHandle
import android.provider.Settings

import com.android.systemui.dagger.SysUISingleton

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.channels.Channel
import javax.inject.Inject

@SysUISingleton
class GameSpaceManager @Inject constructor(
    private val context: Context,
    private val keyguardStateController: KeyguardStateController,
) {
    private val taskManager by lazy { ActivityTaskManager.getService() }
    private val powerManager by lazy { context.getSystemService(Context.POWER_SERVICE) as PowerManager }
    private val coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _activeGame = MutableStateFlow<String?>(null)
    val activeGame: StateFlow<String?> = _activeGame.asStateFlow()

    private val refreshTrigger = Channel<Unit>(Channel.CONFLATED)
    private var observationJob: Job? = null
    private var screenActive = false

    private val taskStackListener = object : TaskStackListener() {
        override fun onTaskStackChanged() = refresh()
        override fun onTaskRemoved(taskId: Int) = refresh()
    }

    private val broadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    screenActive = false
                    setActiveGame(null)
                    refresh()
                }
                Intent.ACTION_SCREEN_ON -> {
                    screenActive = true
                    refresh()
                }
            }
        }
    }

    private val keyguardCallback = object : KeyguardStateController.Callback {
        override fun onKeyguardShowingChanged() {
            refresh()
        }
    }

    init {
        observe()
    }

    fun observe() {
        if (observationJob != null) return
        screenActive = powerManager.isInteractive

        observationJob = coroutineScope.launch {
            refreshTrigger.receiveAsFlow().collectLatest {
                updateGameState()
            }
        }

        registerReceivers()
        refresh()
    }

    fun unobserve() {
        val job = observationJob ?: return
        job.cancel()
        observationJob = null
        unregisterReceivers()
        setActiveGame(null)
    }

    fun shouldSuppressFullScreenIntent(): Boolean {
        return Settings.System.getIntForUser(
            context.contentResolver,
            Settings.System.GAMESPACE_SUPPRESS_FULLSCREEN_INTENT, 0,
            UserHandle.USER_CURRENT
        ) == 1 && activeGame.value != null
    }

    private fun refresh() {
        refreshTrigger.trySend(Unit)
    }

    private fun registerReceivers() {
        try {
            taskManager.registerTaskStackListener(taskStackListener)
        } catch (_: RemoteException) {}
        context.registerReceiver(
            broadcastReceiver,
            IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            },
            Context.RECEIVER_NOT_EXPORTED
        )
        keyguardStateController.addCallback(keyguardCallback)
    }

    private fun unregisterReceivers() {
        try {
            taskManager.unregisterTaskStackListener(taskStackListener)
        } catch (_: RemoteException) {}
        context.unregisterReceiver(broadcastReceiver)
        keyguardStateController.removeCallback(keyguardCallback)
    }

    private suspend fun updateGameState() {
        if (!canStartGame()) {
            setActiveGame(null)
            return
        }

        val game = getForegroundGame()?.takeIf { canStartGame() }
        setActiveGame(game)
    }

    private fun canStartGame(): Boolean =
        screenActive && powerManager.isInteractive && !keyguardStateController.isShowing

    private fun setActiveGame(game: String?) {
        if (_activeGame.value == game) return
        _activeGame.value = game
        dispatchGameState(game)
    }

    private suspend fun getForegroundGame(): String? = withContext(Dispatchers.IO) {
        try {
            val pkg = taskManager.focusedRootTaskInfo?.topActivity?.packageName
                ?: return@withContext null
            pkg.takeIf(::isInGameList)
        } catch (e: RemoteException) {
            null
        }
    }

    private fun isInGameList(packageName: String): Boolean {
        val games = Settings.System.getStringForUser(
            context.contentResolver,
            Settings.System.GAMESPACE_GAME_LIST,
            UserHandle.USER_CURRENT
        ) ?: return false

        return games.splitToSequence(';').any { it.substringBefore('=') == packageName }
    }

    private fun dispatchGameState(game: String?) {
        val action = if (game != null) ACTION_GAME_START else ACTION_GAME_STOP
        Intent(action).apply {
            setPackage(GAMESPACE_PACKAGE)
            component = ComponentName.unflattenFromString(RECEIVER_CLASS)
            putExtra(EXTRA_CALLER_NAME, context.packageName)
            game?.let { putExtra(EXTRA_ACTIVE_GAME, it) }
            addFlags(
                Intent.FLAG_RECEIVER_REPLACE_PENDING or
                        Intent.FLAG_RECEIVER_FOREGROUND or
                        Intent.FLAG_RECEIVER_INCLUDE_BACKGROUND
            )
            context.sendBroadcastAsUser(this, UserHandle.CURRENT, android.Manifest.permission.MANAGE_GAME_MODE)
        }
    }

    companion object {
        private const val ACTION_GAME_START = "com.android.gamespace.action.GAME_START"
        private const val ACTION_GAME_STOP = "com.android.gamespace.action.GAME_STOP"
        private const val GAMESPACE_PACKAGE = "com.android.gamespace"
        private const val RECEIVER_CLASS = "com.android.gamespace/.gamebar.GameBroadcastReceiver"
        private const val EXTRA_CALLER_NAME = "source"
        private const val EXTRA_ACTIVE_GAME = "package_name"
    }
}
