<?xml version="1.0"?>
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
                version="1.0">

<xsl:template name="root.attributes">
  <xsl:variable name="language" select="(/*/@xml:lang | /*/@lang)[1]"/>
  <xsl:if test="$language">
    <xsl:attribute name="lang"><xsl:value-of select="$language"/></xsl:attribute>
  </xsl:if>
</xsl:template>

</xsl:stylesheet>
