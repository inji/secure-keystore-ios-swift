import LocalAuthentication
import Foundation

class BiometricsImpl: BiometricsProtocol {
    
    private static var popUpTitle: String = ""
    private static var popupDescription: String = ""
    
    // Thread-safe storage for last successful authentication time per key type
    private var lastSuccessfulAuthTime: [String: Date] = [:]
    private let authQueue = DispatchQueue(label: "biometrics.authQueue")
    
    // Queue to manage authentication requests
    private var isAuthenticating = false
    private var authenticationQueue = DispatchQueue(label: "biometrics.authenticationQueue", attributes: .concurrent)
    
    static func updatePopup(title: String, desc: String) {
        popUpTitle = title
        popupDescription = desc
    }
    
    func authenticateUser(keyType: String, reason: String, completion: @escaping (Bool, Error?) -> Void) {
        authenticationQueue.async(flags: .barrier) {
            self.performAuthentication(keyType: keyType, reason: reason, completion: completion)
        }
    }
    
    private func performAuthentication(keyType: String, reason: String, completion: @escaping (Bool, Error?) -> Void) {
        // Ensure that only one authentication is happening at a time
        while isAuthenticating {
            Thread.sleep(forTimeInterval: 0.1)
        }
        
        isAuthenticating = true
        let isAuthRequired=isAuthenticationRequired(forKeyType: keyType)
        if(!isAuthRequired)
        {
            DispatchQueue.main.async {
                completion(true, nil)
            }
            isAuthenticating = false
            return
        }
        
        let context = LAContext()
        var error: NSError?
        
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, authError in
                DispatchQueue.main.async {
                    if success {
                        self.updateLastSuccessfulAuth(forKeyType: keyType)
                        self.isAuthenticating = false
                        completion(true, nil)
                    } else if let authError = authError as! LAError?, authError.code == LAError.passcodeNotSet {
                        // Passcode not set for automation purposes
                        if let enableAuth = Bundle.main.infoDictionary?["ENABLE_AUTH"] as? String, enableAuth == "true"{
                            self.isAuthenticating = false
                            completion(false, error)
                        }
                        else{
                            self.updateLastSuccessfulAuth(forKeyType: keyType)
                            self.isAuthenticating = false
                            completion(true, nil)
                        }
                    } else {
                        self.isAuthenticating = false
                        completion(false, authError)
                    }
                }
            }
        } else {
            if let enableAuth = Bundle.main.infoDictionary?["ENABLE_AUTH"] as? String, enableAuth == "true"{
                self.isAuthenticating = false
                completion(false, error)
            }
            else{
                self.updateLastSuccessfulAuth(forKeyType: keyType)
                self.isAuthenticating = false
                completion(true, nil)
            }
        }
    }
    
    // Method to check if biometrics are enabled
    func hasBiometricsEnabled() -> Bool {
        let context = LAContext()
        var error: NSError?
        
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }
    
    enum AvailableBiometricType: String {
        case face = "FACE"
        case fingerprint = "FINGERPRINT"
        case none = "NONE"
    }
    
    func getAvailableBiometricType() -> String {
        let context = LAContext()
        var error: NSError?
        
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        
        if #available(iOS 11.0, *) {
            switch context.biometryType {
            case .faceID:
                return AvailableBiometricType.face.rawValue
            case .touchID:
                return AvailableBiometricType.fingerprint.rawValue
            case .none:
                return AvailableBiometricType.none.rawValue
            @unknown default:
                return AvailableBiometricType.none.rawValue
            }
        } else {
            return canEvaluate ? AvailableBiometricType.fingerprint.rawValue : AvailableBiometricType.none.rawValue
        }
    }
    
    // Private method to check if authentication is required based on the key type and its timeout
    private func isAuthenticationRequired(forKeyType keyType: String) -> Bool {
        return authQueue.sync {
            let authTimeOutForKeyType: TimeInterval = getAuthTimeOutForKeyType(keyType: keyType)
            guard authTimeOutForKeyType >= 0 else {
                return false
            }
            guard let lastAuth: Date = self.lastSuccessfulAuthTime[keyType] else {
                if(authTimeOutForKeyType > -1)
                {
                    return true
                }
                return false
            }
            let timeout = authTimeOutForKeyType
            return Date().timeIntervalSince(lastAuth) > timeout
        }
    }
    
    // Private method to update the last successful authentication time for the specific key type
    private func updateLastSuccessfulAuth(forKeyType keyType: String) {
        authQueue.sync {
            lastSuccessfulAuthTime[keyType] = Date()
        }
    }

}
