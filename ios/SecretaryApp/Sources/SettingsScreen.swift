import SwiftUI
import SecretaryVaultAccess
import SecretaryVaultAccessUI

/// Per-vault settings: retention window (days) + re-auth grace (minutes), plus a
/// "This Device" section that revokes this device's biometric wrap slot. Save is
/// gated by the shared re-auth gate (a settings change is a vault write) and, on
/// success, retargets the live gate to the new grace window. Mirrors the macOS
/// `MacSettingsView`. Render is host-untested (#417); the `accessibilityIdentifier`
/// hooks back a future instrumented assertion.
@MainActor
struct SettingsScreen: View {
    @StateObject private var viewModel: SettingsViewModel
    @StateObject private var deviceViewModel: DeviceSlotViewModel
    /// Called after a successful "Forget This Device". The parent dismisses this
    /// screen and locks: clearing the enclave key makes the write-reauth gate a
    /// permanent no-op for the rest of the session, so it must not continue.
    let onForgotten: () -> Void

    /// Drives the "Forget This Device" confirmation dialog.
    @State private var confirmForget = false

    /// Live text for the two numeric inputs, seeded from the VM after `load()` and
    /// pushed back into it by `commitSettingsEdits` at Save. See `SettingsEditBuffer`
    /// for why these are buffered rather than bound with `TextField(value:format:)`
    /// (#459 — on iOS the number pad has no Return key, so focus loss is the only
    /// commit trigger a `value:format:` binding gets).
    @State private var edits = SettingsEditBuffer()
    /// Set when a field doesn't hold a whole number at Save time. View-local on
    /// purpose: unparseable text never reaches the VM, so it has no VM error to
    /// surface. Cleared on every Save attempt.
    @State private var inputError: String?

    init(viewModel: SettingsViewModel,
         deviceViewModel: DeviceSlotViewModel,
         onForgotten: @escaping () -> Void) {
        self._viewModel = StateObject(wrappedValue: viewModel)
        self._deviceViewModel = StateObject(wrappedValue: deviceViewModel)
        self.onForgotten = onForgotten
    }

    /// The Form's shared message area. Extracted from `body` rather than written
    /// inline: `body` on this screen is already near SwiftUI's expression
    /// type-check ceiling, where one more nested branch trips "unable to type-check
    /// in reasonable time" (exit 65).
    ///
    /// `inputError` describes the most recent Save attempt, which was refused before
    /// reaching the VM — so the VM's banner/error still hold the PREVIOUS attempt's
    /// outcome and are shown only when there is no input error. Without this, a
    /// bad-input Save after a good one would render "Settings saved" directly above
    /// "not saved" (the VM clears its own banner inside `save()`, which this path
    /// never calls, and `banner` is private(set) so the view cannot clear it).
    /// Mirrors the same precedence rule in `MacSettingsView`.
    @ViewBuilder private var messages: some View {
        if let inputError {
            Text(inputError)
                .font(.footnote).foregroundStyle(Color.red)
                .accessibilityIdentifier("settings-input-error")
        } else {
            if let banner = viewModel.banner {
                Text(banner.text)
                    .font(.footnote).foregroundStyle(Color.secondary)
                    .accessibilityIdentifier("settings-notice")
            }
            if let error = viewModel.error {
                Text(settingsErrorMessage(error))
                    .font(.footnote).foregroundStyle(Color.red)
                    .accessibilityIdentifier("settings-error")
            }
        }
    }

    var body: some View {
        Form {
            messages

            Section {
                LabeledContent("Delete trash after") {
                    HStack(spacing: 4) {
                        TextField("Days", text: $edits.retentionText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 80)
                            .accessibilityIdentifier("settings-retention-days")
                        Text("days").foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Trash")
            } footer: {
                Text("Trashed items older than this are eligible for permanent purge "
                     + "(\(viewModel.retentionDaysRange.lowerBound)–\(viewModel.retentionDaysRange.upperBound) days).")
            }

            Section {
                LabeledContent("Re-auth grace") {
                    HStack(spacing: 4) {
                        TextField("Minutes", text: $edits.graceText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 80)
                            .accessibilityIdentifier("settings-grace-minutes")
                        Text("min").foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Security")
            } footer: {
                Text("After a Face ID / passcode check, writes within this window don't re-prompt "
                     + "(\(viewModel.graceMinutesRange.lowerBound)–\(viewModel.graceMinutesRange.upperBound) min; "
                     + "0 re-authenticates every write).")
            }

            // Grouped with "Security" (both are this-device security concerns) and
            // placed above Save, which commits only the two numeric fields. Hidden
            // entirely when this device is not enrolled: nothing to forget, and a
            // permanently-disabled destructive control is noise. `isEnrolled` is a
            // snapshot from the VM's init, so consulting it per render is free.
            if deviceViewModel.isEnrolled {
                Section {
                    Button(role: .destructive) {
                        confirmForget = true
                    } label: {
                        Text("Forget This Device")
                    }
                    .disabled(deviceViewModel.isBusy || viewModel.isWriting)
                    .accessibilityIdentifier("settings-forget-device")
                    // Scoped to this section (not the shared banner/error area at
                    // top): a revocation failure is a different action than a
                    // settings save.
                    if let deviceError = deviceViewModel.error {
                        Text(deviceSlotErrorMessage(deviceError))
                            .font(.footnote).foregroundStyle(.red)
                            .accessibilityIdentifier("settings-forget-error")
                    }
                } header: {
                    Text("This Device")
                } footer: {
                    Text("Removes Face ID unlock for this vault on this device. "
                         + "You'll need your master password to unlock, and can turn "
                         + "Face ID back on then. Other devices are unaffected.")
                }
            }

            Section {
                Button {
                    save()
                } label: {
                    Text("Save")
                }
                // Symmetric with the Forget button: both writers share this screen,
                // so a settings save must not fire while a revocation is in flight.
                // Also off until the settings have loaded (#933): until then the
                // fields hold no persisted value to edit.
                .disabled(viewModel.isWriting || deviceViewModel.isBusy || !viewModel.hasLoaded)
                .accessibilityIdentifier("settings-save")
            }
        }
        .navigationTitle("Settings")
        .secretaryScreenChrome()
        .confirmationDialog("Forget this device?",
                            isPresented: $confirmForget,
                            titleVisibility: .visible) {
            Button("Forget This Device", role: .destructive) {
                Task {
                    await deviceViewModel.forget()
                    // Lock whenever this device's credential is gone — which is
                    // exactly what `.forgotten` means, NOT "the revocation
                    // succeeded". `forget()` reaches `.forgotten` on full success
                    // AND on a partial failure that already tore down the enclave
                    // key (leaving the write-reauth gate a permanent no-op);
                    // continuing then would silently ungate every later write. A
                    // cancelled Face ID prompt (no teardown) and a failed slot
                    // removal (credential intact) both stay `.idle`, leaving the
                    // session untouched with the error rendered in the section above.
                    //
                    // Do NOT "simplify" this to lock only on a fully successful
                    // revocation — that reinstates the ungated-session bug. Pinned
                    // cross-platform by testPartialFailureThatTearsDownCredentialStillLocks
                    // and testPortFailureDoesNotReachForgotten in DeviceSlotViewModelTests.
                    if deviceViewModel.state == .forgotten { onForgotten() }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("You'll need your master password to unlock this vault on this device. "
                 + "Other devices are unaffected.")
        }
        .onAppear {
            // The read runs off the main actor (#933); seed the fields once it lands.
            Task {
                await viewModel.load()
                edits.seed(retentionDays: viewModel.retentionDays, graceMinutes: viewModel.graceMinutes)
            }
            // The fields have just been re-seeded from disk, so a refusal left over
            // from an earlier Save no longer describes anything on screen. Cleared
            // unconditionally rather than relying on this view's `@State` being
            // fresh on every appearance.
            inputError = nil
        }
    }

    /// Commit the typed text into the VM, then save. On unparseable input nothing is
    /// written — surfacing that beats persisting a value the user never typed.
    /// `commitSettingsEdits` re-seeds the fields to the clamped values on success, so
    /// the display and the value being written stay identical.
    private func save() {
        inputError = nil
        guard commitSettingsEdits(&edits, into: viewModel) else {
            inputError = settingsInputErrorMessage()
            return
        }
        Task { await viewModel.save() }
    }
}
