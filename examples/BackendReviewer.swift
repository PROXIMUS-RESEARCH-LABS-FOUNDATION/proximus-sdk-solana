// The authenticated backend must return client.authorize(action), including its execution claim.
import Foundation

// iOS 15+/macOS 12+ example calling YOUR authenticated backend, not Proximus directly.
// No long-lived Proximus key belongs in an application binary.
struct SecurityVerdict: Decodable {
    let ok: Bool
    let request_id: String
    let analysis_status: String
    let verdict: String
    let risk_score: Double
    let environment: String
}
enum ReviewFailure: Error { case invalidEndpoint, unavailable, invalidResponse, decisionRequired }
final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
@available(iOS 15.0, macOS 12.0, *)
func reviewWithBackend(endpoint: URL, action: Data, requestId: String, appSessionToken: String) async throws -> SecurityVerdict {
    guard endpoint.scheme == "https", endpoint.user == nil, endpoint.password == nil,
          action.count <= 65536 else { throw ReviewFailure.invalidEndpoint }
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = 15
    configuration.timeoutIntervalForResource = 20
    let session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: endpoint)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("Bearer \(appSessionToken)", forHTTPHeaderField: "Authorization")
    request.httpBody = action
    let (data, response) = try await session.data(for: request)
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), data.count <= 1048576 else { throw ReviewFailure.unavailable }
    let review = try JSONDecoder().decode(SecurityVerdict.self, from: data)
    guard review.ok, review.request_id == requestId, review.analysis_status == "completed",
          ["allow", "challenge", "block"].contains(review.verdict),
          ["sandbox", "production"].contains(review.environment),
          review.risk_score.isFinite, (0...1).contains(review.risk_score) else { throw ReviewFailure.invalidResponse }
    guard review.verdict == "allow" else { throw ReviewFailure.decisionRequired }
    return review
}
