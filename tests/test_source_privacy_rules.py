"""Source rules must catch real file timestamp and account sign-up code, and leave look-alikes alone."""

import pytest

from reviewgate_collector.privacy_storekit_rules import analyze_optional_source

FILE_TIMESTAMP = "NSPrivacyAccessedAPICategoryFileTimestamp"


def _scan(tmp_path, code):
    (tmp_path / "App.swift").write_text(code, encoding="utf-8")
    return analyze_optional_source(tmp_path / ".", [])


@pytest.mark.parametrize(
    "code",
    [
        "let d = try FileManager.default.attributesOfItem(atPath: p)[.creationDate] as? Date",
        "let d = attrs[FileAttributeKey.modificationDate] as? Date",
        "let key: FileAttributeKey = .creationDate",
        "try fm.setAttributes([.modificationDate: Date()], ofItemAtPath: p)",
        "let keys: [FileAttributeKey] = [\n    .size,\n    .creationDate,\n]",
        "let v = try url.resourceValues(forKeys: [.creationDateKey])\nprint(v.creationDate as Any)",
        "let v = try url.resourceValues(forKeys: [.contentModificationDateKey])",
        "let d = (attrs as NSDictionary).fileModificationDate()",
        "NSDate *d = attrs[NSFileModificationDate];",
        "[url getResourceValue:&d forKey:NSURLCreationDateKey error:nil];",
        "[url getResourceValue:&d forKey:NSURLContentModificationDateKey error:nil];",
    ],
)
def test_file_timestamp_apis_are_caught(tmp_path, code):
    assert FILE_TIMESTAMP in _scan(tmp_path, code)["undeclared_required_reason_apis"]


@pytest.mark.parametrize(
    "code",
    [
        # Photos: the line that wrongly flagged muhammadahmad665/live-wallpaper
        "let creationRequest = PHAssetCreationRequest.forAsset()\ncreationRequest.creationDate = Date()",
        "let taken = asset.creationDate",
        "let dates = [asset.creationDate, photos[0].creationDate, last?.modificationDate]",
        'options.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: false)]',
        "let sorted = notes.sorted { $0.creationDate < $1.creationDate }",
        r"let key = [\Note.creationDate]",
    ],
)
def test_other_creation_dates_are_not_file_timestamps(tmp_path, code):
    assert _scan(tmp_path, code)["undeclared_required_reason_apis"] == []


@pytest.mark.parametrize(
    "code",
    [
        "try await client.auth.signUp(email: email, password: password)",
        "func signUpWithEmail(_ email: String) {}",
        "func signup() async throws {}",
        "struct SignUpView: View {}",
        "enum Route { case login, signUp }",
        'Button("Sign Up") { submit() }',
        'Text("Create Account")',
        "Auth.auth().createUser(withEmail: email, password: password)",
        "SignInWithAppleButton(.signUp) { _ in } onCompletion: { _ in }",
        # An app can have both an account and an offer
        "let signUpBonus = 200\nfunc signUp() {}",
    ],
)
def test_account_sign_up_without_deletion_is_caught(tmp_path, code):
    issues = _scan(tmp_path, code)["account_issues"]
    assert len(issues) == 1 and "5.1.1(v)" in issues[0]


@pytest.mark.parametrize(
    "code",
    [
        # Credit card offers: the vocabulary that wrongly flagged novus-tech-tw/CardWise
        "var customSignUpBonus: SignUpBonus?",
        "func updateSignUpOffer(for card: UserCard, bonus: SignUpBonus?) {}",
        "let deadline = card.signUpBonusDeadline(for: offer)",
        "enum Ranking { case signupFirst, purchaseReward }",
        "enum Kind { case activation, signup }",
        'Text("Sign up bonus")',
        'Text("Sign-up bonus first")',
    ],
)
def test_sign_up_offers_are_not_accounts(tmp_path, code):
    assert _scan(tmp_path, code)["account_issues"] == []


def test_sign_up_with_deletion_flow_is_clean(tmp_path):
    assert _scan(tmp_path, "func signUp() {}\nfunc deleteAccount() {}")["account_issues"] == []
