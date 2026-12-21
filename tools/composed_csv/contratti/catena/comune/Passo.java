package banco;

import java.util.*;
import java.util.concurrent.Callable;

/** Un passo di una prova di contratto: scrive una riga OK o FAIL e prosegue, così un giro mostra tutti i blocchi. */
public final class Passo {
  public static Object testaCsv(java.lang.reflect.Constructor<?> nuovo,Object... valori) throws Exception {
    // D-166 aggiunge termWait, assente nelle pratiche sintetiche.
    var campi=nuovo.getDeclaringClass().getRecordComponents();
    if(campi.length==valori.length+1 && campi[valori.length].getName().equals("termWait"))
      valori=Arrays.copyOf(valori,campi.length);
    return nuovo.newInstance(valori);
  }
  private Passo() {}

  public static <T> T prova(String nome,Callable<T> azione) {
    try {
      T esito=azione.call();
      System.out.println("OK "+nome);
      return esito;
    } catch(Throwable errore) {
      Throwable causa=errore;
      while(causa instanceof java.lang.reflect.InvocationTargetException && causa.getCause()!=null) causa=causa.getCause();
      System.out.println(("FAIL "+nome+" | "+causa).replaceAll("\\s+"," "));
      int righe=0;
      for(var punto:causa.getStackTrace())
        if(punto.getClassName().startsWith("it.comune") && righe++<5) System.out.println("  "+punto);
      if(causa.getCause()!=null) System.out.println("  causa "+causa.getCause().toString().replaceAll("\\s+"," "));
      return null;
    }
  }

  public static void prova(String nome,Verifica azione) {
    prova(nome,()->{ azione.esegui(); return true; });
  }

  public interface Verifica { void esegui() throws Exception; }

  public static void vero(boolean condizione,String altrimenti) {
    if(!condizione) throw new IllegalStateException(altrimenti);
  }

  /** Confronta due documenti JSON già letti come mappe ed elenchi, e nomina i punti diversi. */
  public static void uguali(Object atteso,Object ottenuto) {
    var diverse=new ArrayList<String>();
    confronta("",atteso,ottenuto,diverse);
    vero(diverse.isEmpty(),diverse.size()+" differenze: "+diverse.subList(0,Math.min(8,diverse.size())));
  }

  private static void confronta(String dove,Object a,Object b,List<String> diverse) {
    if(a instanceof Map<?,?> x && b instanceof Map<?,?> y) {
      var nomi=new TreeSet<String>();
      x.keySet().forEach(k->nomi.add(k.toString()));
      y.keySet().forEach(k->nomi.add(k.toString()));
      for(String k:nomi) confronta(dove+"/"+k,x.containsKey(k)?x.get(k):"(assente)",y.containsKey(k)?y.get(k):"(assente)",diverse);
    } else if(a instanceof List<?> x && b instanceof List<?> y && x.size()==y.size())
      for(int i=0;i<x.size();i++) confronta(dove+"/"+i,x.get(i),y.get(i),diverse);
    else if(!Objects.equals(a,b)) diverse.add(dove+" atteso "+breve(a)+" ottenuto "+breve(b));
  }

  private static String breve(Object valore) {
    String t=String.valueOf(valore);
    return t.length()>60?t.substring(0,60)+"...":t;
  }

  /**
   * Chiama il codice del modulo con le opzioni nuove accese, se il giro le accende: i moduli le ricevono come ultimo argomento booleano.
   * Una versione che non le conosce si chiama com'è. Metodo null: costruttore.
   */
  @SuppressWarnings("unchecked")
  public static <T> T opzioni(Class<?> tipo,String metodo,Object... argomenti) throws Exception {
    Object[] accesi=Arrays.copyOf(argomenti,argomenti.length+1);
    accesi[argomenti.length]=true;
    var candidati=metodo==null?tipo.getDeclaredConstructors():tipo.getDeclaredMethods();
    for(Object[] valori:Boolean.getBoolean("banco.opzioni")?new Object[][]{accesi,argomenti}:new Object[][]{argomenti})
      for(var c:candidati) {
        var forma=c.getParameterTypes();
        boolean adatto=forma.length==valori.length && (metodo==null || c.getName().equals(metodo));
        for(int i=0;adatto && i<forma.length;i++) adatto=forma[i]==boolean.class?valori[i] instanceof Boolean:valori[i]==null || forma[i].isInstance(valori[i]);
        if(!adatto) continue;
        c.setAccessible(true);
        return (T)(c instanceof java.lang.reflect.Method m?m.invoke(null,valori):((java.lang.reflect.Constructor<?>)c).newInstance(valori));
      }
    throw new NoSuchMethodException(tipo.getSimpleName()+"."+metodo);
  }
}
