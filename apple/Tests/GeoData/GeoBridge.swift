import Darwin
import Foundation

public var validations: [[Data]] = []
public var creations: [[Data]] = []
public var ordinary: [Data] = []
public var creationFails = false

private func bytes(_ ptr: UnsafeMutableRawPointer?, _ size: Int32) -> Data {
    Data(bytes: ptr!, count: Int(size))
}

public var created: [UInt8] = []
public func RLGeoDataGroups(_ kind: UnsafeMutablePointer<CChar>?, _ bytes: UnsafeMutableRawPointer?,
                            _ size: Int32) -> UnsafeMutablePointer<CChar>? {
    guard bytes?.load(as: UInt8.self) != 255 else { return strdup(#"{"error":"invalid"}"#) }
    return strdup(String(cString: kind!) == "geoip" ?
        #"{"groups":["test"],"error":null}"# : #"{"groups":["site"],"error":null}"#)
}

public func RLValidateConfigWithGeoData(_ profile: UnsafeMutableRawPointer?, _ count: Int32,
    _ ip: UnsafeMutableRawPointer?, _ a: Int32, _ site: UnsafeMutableRawPointer?, _ b: Int32) -> UnsafeMutablePointer<CChar>? {
    validations.append([bytes(profile, count), bytes(ip, a), bytes(site, b)])
    guard a == 1, b == 1, site?.load(as: UInt8.self) == 3,
          ip?.load(as: UInt8.self) == profile?.load(as: UInt8.self) else {
        return strdup(#"{"error":"missing group"}"#)
    }
    return strdup(#"{"groups":null,"error":null}"#)
}

public func RLCreateWithGeoData(_ profile: UnsafeMutableRawPointer?, _ count: Int32,
    _ ip: UnsafeMutableRawPointer?, _ a: Int32, _ site: UnsafeMutableRawPointer?, _ b: Int32) -> UInt64 {
    creations.append([bytes(profile, count), bytes(ip, a), bytes(site, b)])
    created = [ip!.load(as: UInt8.self), site!.load(as: UInt8.self)]
    return creationFails ? 0 : 42
}

#if !STOP_RETRY
public func RLCreate(_ profile: UnsafeMutableRawPointer?, _ count: Int32) -> UInt64 {
    ordinary.append(bytes(profile, count))
    return creationFails ? 0 : 41
}
public func RLFree(_ pointer: UnsafeMutablePointer<CChar>) { free(pointer) }
#endif
