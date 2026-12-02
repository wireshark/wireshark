<?xml version="1.0"?>
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
                xmlns:exsl="http://exslt.org/common"
                exclude-result-prefixes="exsl"
                version="1.0">

<xsl:import href="http://docbook.sourceforge.net/release/xsl/current/html/chunk.xsl"/>
<xsl:include href="custom_layer_html_common.xsl"/>

<!-- Render the page using DocBook's head and navigation templates. -->
<xsl:template name="chunk-element-content">
  <xsl:param name="prev"/>
  <xsl:param name="next"/>
  <xsl:param name="nav.context"/>
  <xsl:param name="content"><xsl:apply-imports/></xsl:param>
  <!-- The front page's table of contents already starts with the next page. -->
  <xsl:variable name="front-page" select="not(parent::*) and $nav.context != 'toc'"/>

  <html>
    <xsl:call-template name="root.attributes"/>
    <xsl:call-template name="html.head">
      <xsl:with-param name="prev" select="$prev"/>
      <xsl:with-param name="next" select="$next"/>
    </xsl:call-template>
    <body>
      <xsl:call-template name="body.attributes"/>
      <xsl:variable name="header">
        <xsl:call-template name="header.navigation">
          <xsl:with-param name="prev" select="$prev"/>
          <xsl:with-param name="next" select="$next[not($front-page)]"/>
          <xsl:with-param name="nav.context" select="$nav.context"/>
        </xsl:call-template>
      </xsl:variable>
      <xsl:apply-templates select="exsl:node-set($header)/node()" mode="navigation"/>

      <main><xsl:copy-of select="$content"/></main>

      <xsl:variable name="footer">
        <xsl:call-template name="footer.navigation">
          <xsl:with-param name="prev" select="$prev"/>
          <xsl:with-param name="next" select="$next"/>
          <xsl:with-param name="nav.context" select="$nav.context"/>
        </xsl:call-template>
      </xsl:variable>
      <xsl:apply-templates select="exsl:node-set($footer)/node()" mode="navigation"/>
    </body>
  </html>
  <xsl:value-of select="$chunk.append"/>
</xsl:template>

<xsl:template match="@*|node()" mode="navigation">
  <xsl:copy>
    <xsl:apply-templates select="@*|node()" mode="navigation"/>
  </xsl:copy>
</xsl:template>

<xsl:template match="table" mode="navigation">
  <table role="presentation">
    <xsl:apply-templates select="@*|node()" mode="navigation"/>
  </table>
</xsl:template>

<!-- Keep DocBook's footer links and column layout without a layout table. -->
<xsl:template match="div[@class='navfooter']/table" mode="navigation">
  <nav class="navfooter-links" aria-label="Page navigation">
    <xsl:for-each select="tr/td">
      <div class="text-{@align}">
        <xsl:apply-templates select="node()" mode="navigation"/>
      </div>
    </xsl:for-each>
  </nav>
</xsl:template>

<xsl:template match="th[not(normalize-space(translate(., '&#160;', ' ')))]" mode="navigation">
  <td><xsl:apply-templates select="@*|node()" mode="navigation"/></td>
</xsl:template>

<xsl:template match="@accesskey" mode="navigation"/>

</xsl:stylesheet>
