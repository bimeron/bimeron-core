#if BIMERON_PROMPT_FIXTURE
import FixtureABI
import Foundation

func routePromptFixture(_ handle: UInt64, _ data: Data, _ complete: ((Data?) -> Void)?) -> Bool {
    guard let separator = data.firstIndex(of: 10),
          separator - data.startIndex <= 32,
          let command = String(data: data[..<separator], encoding: .utf8) else { return false }
    if command == "fixture_prompt_handle", data.count == separator + 1 {
        complete?(Data(String(handle).utf8))
        return true
    }
    let operations: [String: Int32] = [
        "fixture_prompt_pending": 0, "fixture_prompt_ssh": 1,
        "fixture_prompt_reply": 2, "fixture_prompt_cancel": 3, "fixture_prompt_ssconf": 4,
        "fixture_prompt_seed_ssh": 5, "fixture_prompt_seed_ssconf": 6
    ]
    guard let operation = operations[command] else { return false }
    let payload = data[data.index(after: separator)...]
    guard handle != 0, (1...4096).contains(payload.count) else {
        complete?(Data("false".utf8))
        return true
    }
    let pointer = payload.withUnsafeBytes {
        FixtureABI.RLPromptFixture(handle, 1, operation, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
    }
    guard let pointer else {
        complete?(nil)
        return true
    }
    defer { FixtureABI.RLFree(pointer) }
    complete?(Data(String(cString: pointer).utf8))
    return true
}
#endif
