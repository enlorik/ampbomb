import java.util.regex.Pattern;

class QuotedLiteral {
    static Pattern TOKEN = Pattern.compile("^\\Q(a+)+\\E$");

    static boolean isExactLiteral(String value) {
        return TOKEN.matcher(value).matches();
    }
}
