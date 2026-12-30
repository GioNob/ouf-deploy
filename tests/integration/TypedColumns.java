package it.comune.trieste.ouf.onboarding.application;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.StringJoiner;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.core.env.StandardEnvironment;

/** Exercise the actual readers from the verified Onboarding application. */
public final class TypedColumns {
    public static void main(String[] args) throws Exception {
        int limit = Integer.parseInt(args[0]);
        System.setProperty("ouf.onboarding.row-model.csv-reader-proofs-v1", "true");
        var inspector = new ManagedFileContentInspector(new StandardEnvironment());
        if (limit != 512 || inspector.csvColumns() != limit) throw new AssertionError("Limite tipizzato diverso");
        for (int width : new int[]{limit, limit + 1}) {
            var names = new StringJoiner(",");
            var values = new StringJoiner(",");
            var bytes = new ByteArrayOutputStream();
            try (var book = new XSSFWorkbook()) {
                var sheet = book.createSheet();
                var header = sheet.createRow(0);
                var row = sheet.createRow(1);
                for (int i = 0; i < width; i++) {
                    names.add("c" + i);
                    values.add("1");
                    header.createCell(i).setCellValue("c" + i);
                    row.createCell(i).setCellValue(1);
                }
                book.write(bytes);
            }
            byte[] csv = (names + "\n" + values + "\n").getBytes(StandardCharsets.UTF_8);
            try {
                var result = RowCsv.count(",", csv, RowCsvReaderProofs.contract(RowCsvReaderProofs.V3));
                if (width > limit || result.readers().size() != width || result.rows() != 1)
                    throw new AssertionError("Limite CSV non rispettato");
            } catch (IllegalArgumentException ex) {
                if (width <= limit || !"CSV_READER_LIMIT".equals(ex.getMessage())) throw ex;
            }
            var preview = inspector.excel().preview(bytes.toByteArray(), "xlsx", 0, 1);
            if (width == limit) {
                if (preview.choice() == null || preview.columns().size() != width)
                    throw new AssertionError("Tabella Excel incompleta");
            } else if (preview.choice() != null || !"SHEET_LIMIT".equals(preview.rejection())
                       || !preview.detail().contains("troppe colonne")) {
                throw new AssertionError("Manca il motivo del rifiuto Excel");
            }
        }
        System.out.println("CSV e Excel accettano 512 colonne. La tabella di 513 supera il limite, dividila in file più piccoli.");
    }
}
