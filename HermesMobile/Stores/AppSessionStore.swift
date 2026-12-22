import Foundation

@MainActor
@Observable
final class AppSessionStore {
    private enum SecureKeys {
        static let accessToken = "session.accessToken"
        static let refreshToken = "session.refreshToken"
    }

    var state: AppSessionState {
        didSet { persistence.saveSessionState(state) }
    }
    var isBootstrapping = false
    var lastErrorMessage: String?

    /// Called after the relay rejects the refresh token. The tokens are
    /// already cleared; the device has to pair again.
    @ObservationIgnored
    var onSessionInvalidated: (@MainActor () async -> Void)?

    /// The relay rotates the refresh token on every use, so two refreshes
    /// sent with the same token race and one of them leaves the device with a
    /// token the relay no longer knows. Concurrent callers share this one.
    @ObservationIgnored
    private var inFlightRefresh: Task<String?, Never>?

    private let bootstrapService: any SessionBootstrapServiceProtocol
    private let syncCoordinator: any SyncCoordinatorProtocol
    private let secureStore: any SecureStoreProtocol
    private let persistence: any AppPersistenceStoreProtocol
    private let notificationService: any NotificationServiceProtocol
    private let environmentProvider: @MainActor () -> AppEnvironment

    init(
        bootstrapService: any SessionBootstrapServiceProtocol,
        syncCoordinator: any SyncCoordinatorProtocol,
        secureStore: any SecureStoreProtocol,
        persistence: any AppPersistenceStoreProtocol,
        notificationService: any NotificationServiceProtocol,
        environmentProvider: @escaping @MainActor () -> AppEnvironment
    ) {
        self.bootstrapService = bootstrapService
        self.syncCoordinator = syncCoordinator
        self.secureStore = secureStore
        self.persistence = persistence
        self.notificationService = notificationService
        self.environmentProvider = environmentProvider
        self.state = persistence.loadSessionState() ?? AppSessionState()
    }

    func bootstrap(forceRegistration: Bool = false) async {
        guard !isBootstrapping else { return }

        isBootstrapping = true
        lastErrorMessage = nil
        state.connectionStatus = .connecting
        state.syncStatus = .syncing

        defer { isBootstrapping = false }

        let request = makeRegistrationRequest()
        let accessTokenBeforeBootstrap = await currentAccessToken()
        let needsRegistration =
            forceRegistration
            || !state.deviceRegistered
            || state.deviceID == nil
            || accessTokenBeforeBootstrap == nil

        do {
            if needsRegistration {
                let response = try await bootstrapService.registerDevice(request)
                await applySessionState(response.state, tokens: response.tokens)
            }

            try await loadAndApplySessionState(installationID: request.installationID)
        } catch {
            if await attemptRefreshAndReload(installationID: request.installationID) {
                return
            }

            lastErrorMessage = error.localizedDescription
            state.connectionStatus = .error
            state.syncStatus = .error
        }
    }

    func refreshSession() async {
        await syncCoordinator.sync()
        state.syncStatus = .syncing
        await bootstrap(forceRegistration: false)
    }

    func currentAccessToken() async -> String? {
        await secureStore.retrieve(key: SecureKeys.accessToken)
    }

    func currentRefreshToken() async -> String? {
        await secureStore.retrieve(key: SecureKeys.refreshToken)
    }

    /// Exchanges the refresh token for a new token pair and returns the new
    /// access token, or nil if there is none. Callers must not retry with
    /// their old access token on nil: it is the one the relay just refused.
    func refreshAccessToken() async -> String? {
        if let inFlightRefresh {
            return await inFlightRefresh.value
        }

        let refresh = Task { @MainActor [weak self] () -> String? in
            guard let self else { return nil }
            defer { self.inFlightRefresh = nil }
            return await self.performRefresh()
        }
        inFlightRefresh = refresh
        return await refresh.value
    }

    private func performRefresh() async -> String? {
        guard let refreshToken = await currentRefreshToken() else { return nil }

        do {
            let tokens = try await bootstrapService.refreshAuth(refreshToken: refreshToken)
            try await persist(tokens: tokens)
            return tokens.accessToken
        } catch RelayAPIClient.ClientError.unauthorized {
            // Retrying a refused refresh token can never succeed, and every
            // retry is another 401 against the relay.
            await invalidateSession()
            return nil
        } catch {
            lastErrorMessage = error.localizedDescription
            return nil
        }
    }

    private func invalidateSession() async {
        await clearSession()
        lastErrorMessage = "This device's Hermes session has ended. Pair it again to reconnect."
        await onSessionInvalidated?()
    }

    func applyPairedSession(state: AppSessionState, tokens: AuthTokens) async {
        lastErrorMessage = nil
        await applySessionState(state, tokens: tokens)
    }

    func revokeCurrentSession() async {
        do {
            try await bootstrapService.revokeCurrentSession(accessToken: await currentAccessToken())
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func clearSession() async {
        await secureStore.delete(key: SecureKeys.accessToken)
        await secureStore.delete(key: SecureKeys.refreshToken)

        let retainedInstallationID = state.installationID
        let retainedEndpoint = state.backendEndpoint
        lastErrorMessage = nil
        isBootstrapping = false
        state = AppSessionState(
            installationID: retainedInstallationID,
            backendEndpoint: retainedEndpoint
        )
        persistence.clearSessionState()
    }

    private func persist(tokens: AuthTokens) async throws {
        await secureStore.store(key: SecureKeys.accessToken, value: tokens.accessToken)
        await secureStore.store(key: SecureKeys.refreshToken, value: tokens.refreshToken)
    }

    private func makeRegistrationRequest() -> DeviceRegistrationRequest {
        DeviceRegistrationRequest.current(
            installationID: state.installationID,
            environment: environmentProvider()
        )
    }

    private func loadAndApplySessionState(installationID: UUID) async throws {
        let accessToken = await currentAccessToken()
        var loadedState = try await bootstrapService.loadSession(accessToken: accessToken)
        loadedState = mergeInstallationID(into: loadedState, from: installationID)
        loadedState.syncStatus = .synced
        loadedState.lastSyncAt = .now
        loadedState.pushTokenRegistered = notificationService.isPushTokenRegistered
        state = loadedState
    }

    private func applySessionState(_ remoteState: AppSessionState, tokens: AuthTokens) async {
        try? await persist(tokens: tokens)
        state = mergeInstallationID(into: remoteState, from: state.installationID)
    }

    private func attemptRefreshAndReload(installationID: UUID) async -> Bool {
        guard await refreshAccessToken() != nil else { return false }

        do {
            try await loadAndApplySessionState(installationID: installationID)
            return true
        } catch {
            lastErrorMessage = error.localizedDescription
            return false
        }
    }

    private func mergeInstallationID(into state: AppSessionState, from installationID: UUID) -> AppSessionState {
        var mergedState = state
        mergedState.installationID = installationID
        return mergedState
    }
}
