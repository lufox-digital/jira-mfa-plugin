package de.netresearch.jira.mfa.web;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class NoticeServletTest {
    private static final LocalDate DEADLINE = LocalDate.of(2026, 12, 31);

    @Test
    void theDeadlineDayItselfStillCounts() {
        assertArrayEquals(new String[]{"notice.until", "notice.createNew"}, NoticeServlet.sentenceKeys(DEADLINE, LocalDate.of(2026, 12, 3), false));
        assertArrayEquals(new String[]{"notice.until", "notice.createNew"}, NoticeServlet.sentenceKeys(DEADLINE, DEADLINE, false));
        assertArrayEquals(new String[]{"notice.ended", "notice.createNew"}, NoticeServlet.sentenceKeys(DEADLINE, LocalDate.of(2027, 1, 1), false));
    }

    @Test
    void aUserWithANewPasskeyIsAskedOnlyToDeleteTheOldOne() {
        assertArrayEquals(new String[]{"notice.until", "notice.deleteOld"}, NoticeServlet.sentenceKeys(DEADLINE, DEADLINE, true));
        assertArrayEquals(new String[]{"notice.ended", "notice.deleteOld"}, NoticeServlet.sentenceKeys(DEADLINE, DEADLINE.plusDays(1), true));
    }

    @Test
    void noDeadlineOrAnUnreadableOneMeansNoNotice() {
        assertNull(NoticeServlet.deadline(""));
        assertNull(NoticeServlet.deadline(null));
        assertNull(NoticeServlet.deadline("31.12.2026"));
        assertEquals(DEADLINE, NoticeServlet.deadline("2026-12-31"));
    }

    @Test
    void theDateIsWrittenInThePageLanguage() {
        assertEquals("31.\u00a0Dezember\u00a02026", new Messages(k -> null, Locale.GERMANY).date(DEADLINE), "non-breaking spaces");
        assertEquals("December\u00a031,\u00a02026", new Messages(k -> null, Locale.ENGLISH).date(DEADLINE));
        assertEquals("December\u00a031,\u00a02026", new Messages(k -> null, Locale.FRENCH).date(DEADLINE), "a language without texts gets the English date");
    }

    @Test
    void theGermanNoticeReadsAsAgreed() {
        Messages de = new Messages(Map.of(
                Messages.PREFIX + "notice.until", "Ihr Passkey geh\u00f6rt noch zu {0} und gilt nur noch bis {1}.",
                Messages.PREFIX + "notice.createNew", "Legen Sie jetzt unter {0} einen neuen Passkey an und l\u00f6schen Sie danach den alten.")::get,
                Locale.GERMANY);
        assertEquals("Ihr Passkey geh\u00f6rt noch zu jira.netresearch.de und gilt nur noch bis 31.\u00a0Dezember\u00a02026.",
                de.html("notice.until", "jira.netresearch.de", de.date(DEADLINE)));
        assertEquals("Legen Sie jetzt unter <a href=\"/s\">Best\u00e4tigung</a> einen neuen Passkey an und l\u00f6schen Sie danach den alten.",
                de.htmlWith("notice.createNew", "<a href=\"/s\">Best\u00e4tigung</a>"));
    }
}
