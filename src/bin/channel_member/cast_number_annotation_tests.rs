use super::strip_cast_number_annotations;

#[test]
fn strips_the_scientific_annotation_of_large_integers() {
    assert_eq!(
        strip_cast_number_annotations("11155111 [1.115e7]\n"),
        "11155111"
    );
    assert_eq!(
        strip_cast_number_annotations("7\n100000 [1e5]"),
        "7\n100000"
    );
}

#[test]
fn leaves_every_other_output_shape_unchanged() {
    for value in [
        "3",
        "true",
        "0x3c9D21c388a0Ac5430c0cD9B1BACD19044BE9AE8",
        "0x",
        "[1, 2]",
        "(1, 2)",
        "\"a b\"",
    ] {
        assert_eq!(strip_cast_number_annotations(value), value);
    }
}
