import Foundation
import os.log

internal final class OtplessEventIOImpl: OtplessEventIOContract {

    static let shared = OtplessEventIOImpl()

    private(set) var appId: String = ""

    var trackingIds: (installationId: String, sessionId: String) {
        return (SharedInfoManager.shared.installationId, SharedInfoManager.shared.sessionId)
    }

    private let queue = DispatchQueue(label: "com.otpless.eventio.events")
    private let initLock = NSLock()
    private let retryLock = NSLock()
    private var initialized = false

    /// Events pushed before `initialize` completes, sent once it does (Android keeps up to 100 too).
    /// Guarded by `initLock` together with `initialized`.
    private enum PendingEvent {
        case device(sdkVersion: String, platform: String?, extras: [String: Any]?)
        case track(OtplessTrackEvent, occurredAt: Int64)
    }
    static let maxPendingEvents = 100
    private var pendingEvents = PendingEventBuffer<PendingEvent>(capacity: OtplessEventIOImpl.maxPendingEvents)

    private var deviceEventUseCase: PushDeviceEventUseCase?
    private var trackEventUseCase: PushTrackEventUseCase?
    private var retryFailedUseCase: RetryFailedEventsUseCase?

    private static let log = OSLog(subsystem: "com.otpless.eventio", category: "OtplessEventIO")

    private init() {}

    /// Only the first call takes effect, as on Android: a later call (another SDK, another app id) changes nothing.
    func initialize(appId: String) {
        initLock.lock()
        defer { initLock.unlock() }
        if initialized { return }
        self.appId = appId
        SharedInfoManager.shared.initialize()
        DeviceIdProviderImpl.shared.initialize()
        let repo = EventRepositoryImpl(
            localSource: EventDatabase.getInstance(),
            eventApi: EventApiClient.shared
        )
        deviceEventUseCase = PushDeviceEventUseCase(repository: repo)
        trackEventUseCase = PushTrackEventUseCase(repository: repo)
        retryFailedUseCase = RetryFailedEventsUseCase(repository: repo)
        initialized = true
        for pending in pendingEvents.drain() {
            switch pending {
            case .device(let sdkVersion, let platform, let extras):
                sendDeviceEvent(sdkVersion: sdkVersion, platform: platform, extras: extras)
            case .track(let event, let occurredAt):
                sendTrackEvent(event, occurredAt: occurredAt)
            }
        }
    }

    /// True if the event was kept for after `initialize`.
    private func bufferIfNotInitialized(_ event: @autoclosure () -> PendingEvent) -> Bool {
        initLock.lock(); defer { initLock.unlock() }
        if initialized { return false }
        pendingEvents.add(event())
        return true
    }

    func pushDeviceEvent(sdkVersion: String, platform: String?, extras: [String: Any]?) {
        if bufferIfNotInitialized(.device(sdkVersion: sdkVersion, platform: platform, extras: extras)) { return }
        sendDeviceEvent(sdkVersion: sdkVersion, platform: platform, extras: extras)
    }

    private func sendDeviceEvent(sdkVersion: String, platform: String?, extras: [String: Any]?) {
        queue.async { [weak self] in
            guard let self = self, let useCase = self.deviceEventUseCase else { return }
            let base = SharedInfoManager.shared.buildDeviceEvent()
            var mergedDeviceInfo = base.deviceInfo
            if let extras = extras, !extras.isEmpty {
                for (key, value) in extras {
                    mergedDeviceInfo[key] = value
                }
            }
            let resolvedPlatform: String
            if let platform = platform, !platform.isEmpty {
                resolvedPlatform = platform
            } else {
                resolvedPlatform = base.platform
            }
            let event = base.copy(
                sdkVersion: sdkVersion,
                platform: resolvedPlatform,
                deviceInfo: mergedDeviceInfo,
                deviceIds: DeviceIdProviderImpl.shared.getIds()
            )
            let group = DispatchGroup()
            group.enter()
            Task {
                let result = await useCase(event)
                if case .failure(let error) = result {
                    os_log("pushDeviceEvent failed: %{public}@", log: Self.log, type: .error, error.localizedDescription)
                }
                group.leave()
            }
            group.wait()
        }
    }

    func push(_ event: OtplessTrackEvent) {
        // When it happened, not when the queue gets to it (or when init drains the buffer).
        let occurredAt = Int64(Date().timeIntervalSince1970 * 1000)
        if bufferIfNotInitialized(.track(event, occurredAt: occurredAt)) { return }
        sendTrackEvent(event, occurredAt: occurredAt)
    }

    private func sendTrackEvent(_ event: OtplessTrackEvent, occurredAt: Int64) {
        queue.async { [weak self] in
            guard let self = self, let useCase = self.trackEventUseCase else { return }
            let trackEvent = TrackEvent.from(
                event: event,
                installationId: SharedInfoManager.shared.installationId,
                sessionId: SharedInfoManager.shared.sessionId,
                appId: self.appId,
                occurredAt: occurredAt
            )
            let group = DispatchGroup()
            group.enter()
            Task {
                let result = await useCase(trackEvent)
                if case .failure(let error) = result {
                    os_log("push TrackEvent failed: %{public}@", log: Self.log, type: .error, error.localizedDescription)
                }
                group.leave()
            }
            group.wait()
        }
    }

    func retryFailedEvents() {
        guard initialized else { return }
        queue.async { [weak self] in
            guard let self = self else { return }
            guard self.retryLock.try() else { return }
            let group = DispatchGroup()
            group.enter()
            Task {
                await self.retryFailedUseCase?()
                group.leave()
            }
            group.wait()
            self.retryLock.unlock()
        }
    }
}
