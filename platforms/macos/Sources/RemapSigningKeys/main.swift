// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation

do {
    let command = try SigningKeysCommand.parse(Array(CommandLine.arguments.dropFirst()))
    let outcome = try SigningKeysTool.run(command)
    let message = SigningKeysTool.message(outcome, name: command.identityName)
    try FileHandle.standardOutput.write(contentsOf: Data(message.utf8))
    exit(outcome.exitCode)
} catch {
    let message = "remap-signing-keys: \(error.localizedDescription)\n"
    try? FileHandle.standardError.write(contentsOf: Data(message.utf8))
    exit(2)
}
