import Testing

@Suite("SwiftKeyGen CLI", .tags(.integration))
struct SwiftKeyGenCLIIntegrationTests {
    @Test("Version commands report the same release as help", arguments: [
        ("version", "help"), ("--version", "--help"), ("-V", "-h")
    ])
    func versionReporting(command: String, helpCommand: String) throws {
        let result = try IntegrationTestSupporter.runSwiftKeygen([command])
        try #require(result.succeeded)
        let match = try #require(result.stdout.wholeMatch(of: /swiftkeygen version ([0-9]+\.[0-9]+\.[0-9]+)\n/))

        let help = try IntegrationTestSupporter.runSwiftKeygen([helpCommand])
        try #require(help.succeeded)
        #expect(help.stdout.split(separator: "\n").contains("Version: \(match.1)"))
    }
}
