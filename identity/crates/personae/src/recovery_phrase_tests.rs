use super::*;

const TREZOR_VECTORS: [(&str, &str, &str); 8] = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
    ),
    (
        "80808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
    ),
    (
        "9e885d952ad362caeb4efe34a8e91bd2",
        "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
        "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028",
    ),
    (
        "c0ba5a8e914111210f2bd131f3d5e08d",
        "scheme spot photo card baby mountain device kick cradle pact join borrow",
        "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fca05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612",
    ),
    (
        "23db8160a31d3e0dca3688ed941adbf3",
        "cat swing flag economy stadium alone churn speed unique patch report train",
        "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b59205a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5",
    ),
    (
        "f30f8c1da665478f49b001d94c5fc452",
        "vessel ladder alter error federal sibling chat ability sun glass valve picture",
        "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
    ),
];

const SLIP10_VECTORS: [(&str, &str, &str); 2] = [
    (
        "000102030405060708090a0b0c0d0e0f",
        "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
        "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed",
    ),
    (
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
        "8fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
    ),
];

#[test]
fn the_published_bip39_vectors_hold() {
    for (entropy, words, seed) in TREZOR_VECTORS {
        let phrase = RecoveryPhrase::parse(words).unwrap();
        assert_eq!(phrase.words().collect::<Vec<_>>().join(" "), words);
        assert_eq!(hex::encode(phrase.0.to_entropy()), entropy);
        assert_eq!(hex::encode(phrase.0.to_seed_normalized("TREZOR")), seed);
    }
}

#[test]
fn the_published_slip10_ed25519_master_vectors_hold() {
    for (seed, private, public) in SLIP10_VECTORS {
        let keypair = slip10_ed25519_master(&hex::decode(seed).unwrap());
        assert_eq!(hex::encode(keypair.to_seed()), private);
        assert_eq!(hex::encode(keypair.public_key().to_bytes()), public);
    }
}

#[test]
fn a_made_phrase_typed_back_gives_the_same_key() {
    let made = RecoveryPhrase::generate();
    let words: Vec<_> = made.words().collect();
    assert_eq!(words.len(), RECOVERY_PHRASE_WORDS);
    let typed = format!("  {}\n", words.join("  ").to_uppercase());
    let restored = RecoveryPhrase::parse(&typed).unwrap();
    assert_eq!(restored.keypair().public_key(), made.keypair().public_key());
    assert_ne!(
        RecoveryPhrase::generate().keypair().public_key(),
        made.keypair().public_key()
    );
}

#[test]
fn a_mistyped_phrase_is_refused_without_repeating_it() {
    let words = TREZOR_VECTORS[1].1;
    let refused = |text: &str| RecoveryPhrase::parse(text).unwrap_err();
    assert_eq!(refused(""), RecoveryPhraseError::WordCount(0));
    assert_eq!(
        refused(words.rsplit_once(' ').unwrap().0),
        RecoveryPhraseError::WordCount(11)
    );
    assert_eq!(
        refused(&words.replacen("winner", "winnner", 1)),
        RecoveryPhraseError::UnknownWord(2)
    );
    assert_eq!(
        refused(&words.replacen("legal winner", "winner legal", 1)),
        RecoveryPhraseError::Checksum
    );
    assert_eq!(
        format!("{:?}", RecoveryPhrase::parse(words).unwrap()),
        "RecoveryPhrase(..)"
    );
}

#[test]
fn words_are_given_only_when_some_are_typed_back() {
    let shown = ShownPhrase::make();
    let words: Vec<_> = shown.words().collect();
    let asked = shown.asked();
    assert!(asked.windows(2).all(|pair| pair[0] < pair[1]) && asked[0] >= 1 && asked[2] <= 12);
    let shown = shown.confirm(["wrong", "wrong", "wrong"]).err().expect("refused");
    let typed = asked.map(|place| format!(" {} ", words[place - 1].to_uppercase()));
    let phrase = shown.confirm([&typed[0], &typed[1], &typed[2]]).ok().expect("confirmed");
    assert_eq!(phrase.words().collect::<Vec<_>>(), words);
}
